#!/usr/bin/env python3
"""
batch_qos.py - process ALL capture files of the experiment at once.

Expected file names (flag, run number, side):
    vi_1_air.pcap   vi_1_wire.pcap   vi_2_air.pcap   vi_2_wire.pcap
    vo_1_air.pcap   ...              be_..., bk_...
  separators '_' or '-', side = air|wifi  or  wire|wired|eth, .pcap or .pcapng
  (change NAME_RE below if your names differ)

Usage:
  python3 batch_qos.py --dir captures
  python3 batch_qos.py --dir captures --phone-mac aa:bb:cc:dd:ee:ff --port 5201 \
      --flag-tos vo=0xb8,vi=0x80,be=0x00,bk=0x20

  --phone-mac  optional: if omitted, the phone is auto-detected per air file as the
               station sending the most large QoS Data frames to the AP.
  --flag-tos   optional: the ToS you set for each flag, adds 'tos_sent' / 'dscp_sent'.

Output (in --out, default ./results):
  air_all.csv      every phone-related data frame from all air captures
  wire_all.csv     every iperf3 packet from all wired captures
  air_summary.csv  frames per flag / run / TID     (phone -> AP data only)
  wire_summary.csv packets per flag / run / DSCP   (iperf3 UDP data only)
  compare.csv      one row per flag+run: main TID on air next to main DSCP on wire
"""
import argparse
import io
import os
import re
import shutil
import subprocess
import sys

import pandas as pd

NAME_RE = re.compile(
    r"^(?P<flag>[A-Za-z0-9]+)[_-](?P<run>\d+)[_-](?P<side>air|wifi|wire|wired|eth)\.(pcap|pcapng)$",
    re.IGNORECASE)

AIR = {
    "frame.time_epoch": "time", "frame.len": "frame_len",
    "wlan.ta": "ta", "wlan.ra": "ra", "wlan.sa": "src_mac", "wlan.da": "dst_mac",
    "wlan.bssid": "bssid", "wlan.fc.type_subtype": "subtype", "wlan.fc.ds": "ds",
    "wlan.fc.retry": "retry", "wlan.fc.protected": "protected", "wlan.seq": "seq",
    "wlan.qos.tid": "tid", "wlan.qos.priority": "tid_alt",
    "radiotap.dbm_antsignal": "rssi_dbm", "wlan_radio.data_rate": "rate_mbps",
    "wlan_radio.frequency": "freq_mhz",
}
WIRE = {
    "frame.time_epoch": "time", "frame.len": "frame_len",
    "eth.src": "src_mac", "eth.dst": "dst_mac", "vlan.priority": "pcp",
    "ip.src": "src_ip", "ip.dst": "dst_ip", "ip.dsfield": "tos", "ip.ttl": "ttl",
    "ip.proto": "proto", "udp.srcport": "sport", "udp.dstport": "dport",
    "tcp.srcport": "tcp_sport", "tcp.dstport": "tcp_dport",
}
INT_COLS = ["frame_len", "ds", "seq", "tid", "freq_mhz", "pcp", "ttl", "proto",
            "sport", "dport", "tcp_sport", "tcp_dport", "subtype", "tos", "retry", "protected"]
MAC_COLS = ["ta", "ra", "src_mac", "dst_mac", "bssid"]


# ---------------------------------------------------------------- tshark ---
_known = None
def known_fields():
    global _known
    if _known is None:
        out = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True).stdout
        _known = {l.split("\t")[2] for l in out.splitlines() if l.startswith("F\t")}
    return _known


def tshark_df(pcap, fieldmap, display_filter):
    fields = [f for f in fieldmap if f in known_fields()]
    cmd = ["tshark", "-r", pcap, "-n", "-T", "fields", "-E", "header=y", "-E", "separator=\t",
           "-E", "occurrence=f", "-E", "quote=n", "-Y", display_filter]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[error] tshark failed on {pcap}:\n{res.stderr}")
        return pd.DataFrame(columns=list(fieldmap.values()))
    df = (pd.read_csv(io.StringIO(res.stdout), sep="\t", dtype=str)
          if res.stdout.strip() else pd.DataFrame(columns=fields))
    return df.rename(columns=fieldmap)


def _int(v):
    if pd.isna(v) or v == "":
        return pd.NA
    v = str(v).split(",")[0]
    if v in ("True", "False"):
        return int(v == "True")
    return int(v, 16) if v.startswith("0x") else int(v)


def tidy(df):
    df = df.copy()
    df["time"] = pd.to_numeric(df["time"])
    if "tid_alt" in df:
        alt = df.pop("tid_alt")
        df["tid"] = df["tid"].fillna(alt) if "tid" in df else alt
    for c in INT_COLS:
        if c in df:
            df[c] = df[c].map(_int).astype("Int64")
    for c in ("rssi_dbm", "rate_mbps"):
        if c in df:
            df[c] = pd.to_numeric(df[c].astype(str).str.split(",").str[0], errors="coerce")
    for c in MAC_COLS:
        if c in df:
            df[c] = df[c].str.lower()
    if "tos" in df:
        df["dscp"] = df["tos"] // 4
        df["ecn"] = df["tos"] % 4
    df["t_rel"] = df["time"] - df["time"].min() if len(df) else pd.Series(dtype=float)
    return df


# ------------------------------------------------------------- per file ---
def process_air(path, phone_mac):
    flt = "wlan.fc.type == 2"                       # data frames only
    if phone_mac:
        flt += f" and wlan.addr == {phone_mac}"
    df = tidy(tshark_df(path, AIR, flt))
    if df.empty:
        return df, phone_mac
    if not phone_mac:                               # auto-detect: biggest uplink QoS Data sender
        up = df[(df["subtype"] == 0x28) & (df["ds"] == 1) & (df["frame_len"] > 1000)]
        if up.empty:
            print(f"   [warn] could not auto-detect the phone in {os.path.basename(path)}")
            return df.iloc[0:0], None
        phone_mac = up["ta"].value_counts().idxmax()
        df = df[(df["ta"] == phone_mac) | (df["ra"] == phone_mac)].copy()
    df["direction"] = df["ds"].map({1: "phone->ap", 2: "ap->phone"}).fillna("other")
    df["phone_mac"] = phone_mac
    # uplink iperf3 data = original QoS Data frames from the phone (no retries, no QoS Null)
    df["is_test_data"] = ((df["direction"] == "phone->ap") & (df["subtype"] == 0x28)
                          & (df["retry"].fillna(0) == 0))
    return df, phone_mac


def process_wire(path, port):
    df = tidy(tshark_df(path, WIRE, f"udp.port == {port} or tcp.port == {port}"))
    if df.empty:
        return df
    df["kind"] = df["proto"].map({17: "iperf3_data(udp)", 6: "iperf3_control(tcp)"}).fillna("other")
    df["is_test_data"] = (df["proto"] == 17) & (df["dport"] == port)   # phone -> server
    return df


# ----------------------------------------------------------------- main ---
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", required=True, help="folder with all the pcap files")
    ap.add_argument("--phone-mac", help="phone Wi-Fi MAC (optional, auto-detected otherwise)")
    ap.add_argument("--port", type=int, default=5201)
    ap.add_argument("--flag-tos", help="e.g. vo=0xb8,vi=0x80,be=0,bk=0x20")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    if not shutil.which("tshark"):
        sys.exit("tshark not found: sudo apt install tshark")
    os.makedirs(a.out, exist_ok=True)
    phone_mac = a.phone_mac.lower() if a.phone_mac else None
    flag_tos = {}
    if a.flag_tos:
        for item in a.flag_tos.split(","):
            k, v = item.split("=")
            flag_tos[k.strip().lower()] = int(v, 0)

    air_parts, wire_parts = [], []
    files = sorted(os.listdir(a.dir))
    for name in files:
        m = NAME_RE.match(name)
        if not m:
            if name.lower().endswith((".pcap", ".pcapng")):
                print(f"[skip] {name}: name doesn't match <flag>_<run>_<air|wire>.pcap")
            continue
        flag, run, side = m["flag"].lower(), int(m["run"]), m["side"].lower()
        path = os.path.join(a.dir, name)
        if side in ("air", "wifi"):
            df, mac = process_air(path, phone_mac)
            n = int(df["is_test_data"].sum()) if len(df) else 0
            print(f"[air ] {name:28s} {len(df):7d} frames, {n:7d} phone->AP data   phone={mac}")
            parts = air_parts
        else:
            df = process_wire(path, a.port)
            n = int(df["is_test_data"].sum()) if len(df) else 0
            print(f"[wire] {name:28s} {len(df):7d} packets, {n:6d} iperf3 UDP data")
            parts = wire_parts
        if len(df):
            df.insert(0, "file", name)
            df.insert(0, "run", run)
            df.insert(0, "flag", flag)
            if flag in flag_tos:
                df.insert(3, "tos_sent", flag_tos[flag])
                df.insert(4, "dscp_sent", flag_tos[flag] // 4)
            parts.append(df)

    if not air_parts and not wire_parts:
        sys.exit("no matching capture files found")

    keys = ["flag", "run"]
    air = pd.concat(air_parts, ignore_index=True) if air_parts else pd.DataFrame()
    wire = pd.concat(wire_parts, ignore_index=True) if wire_parts else pd.DataFrame()
    air.to_csv(os.path.join(a.out, "air_all.csv"), index=False)
    wire.to_csv(os.path.join(a.out, "wire_all.csv"), index=False)

    pd.set_option("display.width", 200)
    compare = []
    if len(air):
        up = air[air["is_test_data"]]
        air_sum = up.groupby(keys + ["tid"]).size().rename("frames").reset_index()
        air_sum.to_csv(os.path.join(a.out, "air_summary.csv"), index=False)
        print("\n== AIR: phone -> AP data frames per flag / run / TID ==")
        print(air_sum.pivot_table(index=keys, columns="tid", values="frames", fill_value=0).astype(int))
        compare.append(up.groupby(keys).agg(
            air_frames=("tid", "size"),
            tid_main=("tid", lambda s: s.mode().iat[0] if s.notna().any() else pd.NA),
            tid_share=("tid", lambda s: s.value_counts(normalize=True).iat[0] if s.notna().any() else pd.NA),
            rssi_dbm=("rssi_dbm", "median") if "rssi_dbm" in up else ("tid", lambda s: pd.NA)))
    if len(wire):
        data = wire[wire["is_test_data"]]
        wire_sum = data.groupby(keys + ["dscp"]).size().rename("packets").reset_index()
        wire_sum.to_csv(os.path.join(a.out, "wire_summary.csv"), index=False)
        print("\n== WIRE: iperf3 UDP packets per flag / run / DSCP ==")
        print(wire_sum.pivot_table(index=keys, columns="dscp", values="packets", fill_value=0).astype(int))
        compare.append(data.groupby(keys).agg(
            wire_pkts=("dscp", "size"),
            tos_main=("tos", lambda s: f"0x{int(s.mode().iat[0]):02x}" if s.notna().any() else pd.NA),
            dscp_main=("dscp", lambda s: s.mode().iat[0] if s.notna().any() else pd.NA),
            dscp_share=("dscp", lambda s: s.value_counts(normalize=True).iat[0] if s.notna().any() else pd.NA)))

    cmp_df = pd.concat(compare, axis=1)
    if flag_tos:
        cmp_df.insert(0, "tos_sent", [f"0x{flag_tos[f]:02x}" if f in flag_tos else pd.NA
                                      for f in cmp_df.index.get_level_values("flag")])
    if {"air_frames", "wire_pkts"} <= set(cmp_df.columns):
        cmp_df["air/wire"] = (cmp_df["air_frames"] / cmp_df["wire_pkts"]).round(2)
    cmp_df.to_csv(os.path.join(a.out, "compare.csv"))
    print("\n== per flag / run: air vs wire ==")
    print(cmp_df.to_string())
    print(f"\nfiles written to ./{a.out}/")


if __name__ == "__main__":
    main()
