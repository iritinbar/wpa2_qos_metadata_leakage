#!/usr/bin/env python3
"""
batch_qos.py - Track 4 parser: QoS priority visible below WPA2-CCMP encryption.

Claim it supports:
  WPA2-CCMP encrypts the payload, but the 802.11 QoS priority (TID) stays visible,
  and we check whether traffic classes differ in observable MAC-layer behaviour.

Input: one folder with all captures, named  <flag>_<run>_<air|wire>.pcap(ng)
       e.g. vo_1_air.pcap  vo_1_wire.pcap  be_2_air.pcapng ...
       (separator '_' or '-'; side may also be wifi / wired / eth)

Usage (Linux, macOS or Windows):
  python batch_qos.py --dir pcaps --phone-mac aa:bb:cc:dd:ee:ff \
      --flag-tos vo=0xb8,vi=0x80,be=0x00,bk=0x20
  Options: --port 5201 (iperf3)  --out results  --tshark "C:\\path\\to\\tshark.exe"
           --no-plots

The script only READS the pcaps. Everything it writes goes into --out:

  frames_air.csv        every 802.11 data frame to/from the phone (all fields, frame numbers)
  frames_wire.csv       every iperf3 packet on the wired side
  addba.csv             Block Ack setup/teardown frames (ADDBA/DELBA) - they name a TID
  air_summary.csv       phone->AP data frames per flag / run / TID
  wire_summary.csv      iperf3 UDP packets per flag / run / DSCP
  behaviour.csv         MAC-layer behaviour per flag / run (retry, timing, length, rate, RSSI...)
  timeseries.csv        phone->AP traffic volume per second
  compare.csv           one row per flag/run: TID on air vs DSCP on wire (+ expected mappings)
  evidence_frames.csv   example frame numbers to open in Wireshark for the annotated table
  plots/*.png           figures for the report

Ethics: frames from stations other than the phone are not saved (see printed counts).
"""
import argparse
import io
import os
import re
import shutil
import subprocess
import sys

import pandas as pd

# ------------------------------------------------------------------ setup ---
NAME_RE = re.compile(
    r"^(?P<flag>[A-Za-z0-9]+)[_-](?P<run>\d+)[_-](?P<side>air|wifi|wire|wired|eth)\.(pcap|pcapng)$",
    re.IGNORECASE)

# tshark field -> CSV column.  Fields your tshark doesn't know are skipped with a warning.
AIR = {
    # identity / position in the capture (minimum parser requirement)
    "frame.number": "frame", "frame.time_epoch": "time", "frame.len": "frame_len",
    "wlan.ta": "ta", "wlan.ra": "ra", "wlan.sa": "src_mac", "wlan.da": "dst_mac",
    "wlan.bssid": "bssid", "wlan.fc.type_subtype": "subtype", "wlan.fc.ds": "ds",
    # MAC header: sent in clear text even under WPA2-CCMP
    "wlan.fc.retry": "retry", "wlan.fc.protected": "protected", "wlan.seq": "seq",
    "wlan.qos.tid": "tid", "wlan.qos.priority": "tid_alt",
    "wlan.qos.ack": "ack_policy", "wlan.qos.amsdupresent": "amsdu", "wlan.qos.eosp": "eosp",
    # CCMP header: proves the payload is encrypted (packet number / ext IV)
    "wlan.ccmp.extiv": "ccmp_pn",
    # radiotap / radio info added by the sniffer (not part of the transmitted frame)
    "radiotap.dbm_antsignal": "rssi_dbm", "wlan_radio.data_rate": "rate_mbps",
    "wlan_radio.frequency": "freq_mhz", "wlan_radio.phy": "phy",
    "wlan_radio.11n.mcs_index": "mcs_ht", "wlan_radio.11ac.mcs": "mcs_vht",
    "wlan_radio.11ac.nss": "nss", "wlan_radio.11n.bandwidth": "bw_ht",
    "wlan_radio.11ac.bandwidth": "bw_vht", "radiotap.ampdu.reference": "ampdu_ref",
}
ADDBA = {
    "frame.number": "frame", "frame.time_epoch": "time", "wlan.ta": "ta", "wlan.ra": "ra",
    "wlan.bssid": "bssid", "wlan.fc.protected": "protected",
    "wlan.fixed.action_code": "action_code", "wlan.fixed.dialog_token": "dialog_token",
    "wlan.fixed.baparams.tid": "tid", "wlan.fixed.baparams.buffersize": "buffer_size",
    "wlan.fixed.status_code": "status", "wlan.fixed.delba.param.tid": "delba_tid",
}
WIRE = {
    "frame.number": "frame", "frame.time_epoch": "time", "frame.len": "frame_len",
    "eth.src": "src_mac", "eth.dst": "dst_mac", "vlan.priority": "pcp",
    "ip.src": "src_ip", "ip.dst": "dst_ip", "ip.dsfield": "tos", "ip.ttl": "ttl",
    "ip.proto": "proto", "udp.srcport": "sport", "udp.dstport": "dport",
    "tcp.srcport": "tcp_sport", "tcp.dstport": "tcp_dport",
}
INT_COLS = ["frame", "frame_len", "ds", "seq", "tid", "ack_policy", "amsdu", "eosp", "freq_mhz",
            "phy", "mcs_ht", "mcs_vht", "nss", "bw_ht", "bw_vht", "ampdu_ref", "pcp", "ttl",
            "proto", "sport", "dport", "tcp_sport", "tcp_dport", "subtype", "tos", "retry",
            "protected", "action_code", "dialog_token", "buffer_size", "status", "delba_tid"]
MAC_COLS = ["ta", "ra", "src_mac", "dst_mac", "bssid"]
ADDBA_NAMES = {0: "ADDBA Request", 1: "ADDBA Response", 2: "DELBA"}

# RFC 8325 DSCP -> UP table; values not listed fall back to DSCP >> 3
RFC8325 = {0: 0, 8: 1, 10: 0, 12: 0, 14: 0, 16: 0, 18: 3, 20: 3, 22: 3, 24: 4, 26: 4, 28: 4,
           30: 4, 32: 4, 34: 4, 36: 4, 38: 4, 40: 5, 44: 6, 46: 6, 48: 7, 56: 0}

TSHARK = "tshark"


# ---------------------------------------------------------------- tshark ---
def find_tshark(user_path):
    """tshark on PATH, or Wireshark's default install folder (Windows/macOS)."""
    candidates = [user_path] if user_path else []
    candidates += [shutil.which("tshark"),
                   r"C:\Program Files\Wireshark\tshark.exe",
                   r"C:\Program Files (x86)\Wireshark\tshark.exe",
                   "/Applications/Wireshark.app/Contents/MacOS/tshark"]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    sys.exit("tshark not found. Install Wireshark, or pass --tshark <full path to tshark>")


_known = None
_warned = set()
def known_fields():
    global _known
    if _known is None:
        out = subprocess.run([TSHARK, "-G", "fields"], capture_output=True,
                             encoding="utf-8", errors="replace").stdout
        _known = {l.split("\t")[2] for l in out.splitlines() if l.startswith("F\t")}
    return _known


def tshark_df(pcap, fieldmap, display_filter):
    fields = [f for f in fieldmap if f in known_fields()]
    missing = tuple(f for f in fieldmap if f not in known_fields())
    if missing and missing not in _warned:
        _warned.add(missing)
        print(f"[info] your tshark doesn't have these fields, columns skipped: {list(missing)}")
    cmd = [TSHARK, "-r", pcap, "-n", "-T", "fields", "-E", "header=y", "-E", "separator=\t",
           "-E", "occurrence=f", "-E", "quote=n", "-Y", display_filter]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        print(f"[error] tshark failed on {pcap}:\n{res.stderr}")
        return pd.DataFrame(columns=[fieldmap[f] for f in fields])
    df = (pd.read_csv(io.StringIO(res.stdout), sep="\t", dtype=str)
          if res.stdout.strip() else pd.DataFrame(columns=fields))
    return df.rename(columns=fieldmap)


# ------------------------------------------------------------- cleaning ---
def _int(v):
    if pd.isna(v) or v == "":
        return pd.NA
    v = str(v).split(",")[0].strip()
    if v in ("True", "False"):
        return int(v == "True")
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(float(v))
    except ValueError:
        return pd.NA


def tidy(df):
    df = df.copy()
    if "time" in df:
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
    if "mcs_ht" in df or "mcs_vht" in df:                 # one MCS column, whichever PHY
        df["mcs"] = df.get("mcs_vht", pd.Series(pd.NA, index=df.index)).fillna(
            df.get("mcs_ht", pd.Series(pd.NA, index=df.index)))
    if "ccmp_pn" in df:
        df["ccmp_header"] = df["ccmp_pn"].notna() & (df["ccmp_pn"].astype(str) != "")
    if "tos" in df:
        df["dscp"] = df["tos"] // 4
        df["ecn"] = df["tos"] % 4
    if len(df) and "time" in df:
        df["t_rel"] = df["time"] - df["time"].min()
    return df


# ------------------------------------------------------------- per file ---
def process_air(path, phone_mac):
    flt = "wlan.fc.type == 2" + (f" and wlan.addr == {phone_mac}" if phone_mac else "")
    df = tidy(tshark_df(path, AIR, flt))
    if df.empty:
        return df, phone_mac, 0
    others = 0
    if not phone_mac:  # auto-detect: station sending the most large QoS Data frames to the AP
        up = df[(df["subtype"] == 0x28) & (df["ds"] == 1) & (df["frame_len"] > 1000)]
        if up.empty:
            print(f"   [warn] could not auto-detect the phone in {os.path.basename(path)}")
            return df.iloc[0:0], None, len(df)
        phone_mac = up["ta"].value_counts().idxmax()
        mine = (df["ta"] == phone_mac) | (df["ra"] == phone_mac)
        others = int((~mine).sum())
        df = df[mine].copy()
    df["direction"] = df["ds"].map({1: "phone->ap", 2: "ap->phone"}).fillna("other")
    df["phone_mac"] = phone_mac
    # phone->AP QoS Data (subtype 0x28) = the test traffic; is_test_data = first transmissions only
    df["uplink_qos_data"] = (df["direction"] == "phone->ap") & (df["subtype"] == 0x28)
    df["is_test_data"] = df["uplink_qos_data"] & (df["retry"].fillna(0) == 0)
    # iperf3 sends fixed-size packets: the most common uplink frame size in this capture
    # is the iperf3 size; other sizes are other phone traffic (control connection, apps...)
    sizes = df.loc[df["uplink_qos_data"], "frame_len"]
    iperf_len = sizes.mode().iat[0] if len(sizes) else pd.NA
    df["is_iperf"] = df["uplink_qos_data"] & (df["frame_len"] == iperf_len)
    return df, phone_mac, others


def process_addba(path, phone_mac):
    if not phone_mac:
        return pd.DataFrame()
    flt = f"wlan.fixed.category_code == 3 and wlan.addr == {phone_mac}"   # category 3 = Block Ack
    df = tidy(tshark_df(path, ADDBA, flt))
    if df.empty:
        return df
    if "delba_tid" in df:
        df["tid"] = df["tid"].fillna(df.pop("delba_tid")) if "tid" in df else df.pop("delba_tid")
    df["action"] = df["action_code"].map(ADDBA_NAMES).fillna("other")
    df["from"] = df["ta"].map(lambda m: "phone" if m == phone_mac else "ap")
    return df


def process_wire(path, port):
    df = tidy(tshark_df(path, WIRE, f"udp.port == {port} or tcp.port == {port}"))
    if df.empty:
        return df
    df["kind"] = df["proto"].map({17: "iperf3_data(udp)", 6: "iperf3_control(tcp)"}).fillna("other")
    df["is_test_data"] = (df["proto"] == 17) & (df["dport"] == port)   # phone -> server
    return df


# ------------------------------------------------------------- analysis ---
def mode_or_na(s):
    s = s.dropna()
    return s.mode().iat[0] if len(s) else pd.NA


def behaviour(air):
    """MAC-layer behaviour of the phone's uplink QoS Data, per flag/run."""
    rows = []
    for (flag, run), g in air[air["uplink_qos_data"]].groupby(["flag", "run"]):
        orig = g[g["retry"].fillna(0) == 0].sort_values("time")
        gaps_ms = orig["time"].diff().dropna() * 1000
        dur = orig["time"].max() - orig["time"].min() if len(orig) > 1 else float("nan")
        r = {
            "flag": flag, "run": run,
            "frames_total": len(g), "frames_original": len(orig),
            "retry_rate": g["retry"].fillna(0).mean(),                       # † retry behaviour
            "tids_seen": " ".join(str(int(t)) for t in sorted(g["tid"].dropna().unique())),
            "protected_share": g["protected"].fillna(0).mean(),             # 1.0 = all encrypted
            "ccmp_header_share": g["ccmp_header"].mean() if "ccmp_header" in g else pd.NA,
            "duration_s": dur,
            "frames_per_s": len(orig) / dur if dur and dur > 0 else pd.NA,  # † volume
            "throughput_mbps": orig["frame_len"].sum() * 8 / dur / 1e6 if dur and dur > 0 else pd.NA,
            "interarrival_med_ms": gaps_ms.median(),                         # † timing
            "interarrival_p95_ms": gaps_ms.quantile(0.95) if len(gaps_ms) else pd.NA,
            "len_med": orig["frame_len"].median(),                           # † length
            "len_p95": orig["frame_len"].quantile(0.95) if len(orig) else pd.NA,
            "amsdu_share": g["amsdu"].fillna(0).mean() if "amsdu" in g else pd.NA,
            # aggregated = shares its A-MPDU reference with at least one other frame
            # (some drivers give every frame a reference, even when it is sent alone)
            "ampdu_share": (g.groupby("ampdu_ref")["frame"].transform("size") > 1).mean()
                           if "ampdu_ref" in g and g["ampdu_ref"].notna().any() else pd.NA,
            "rate_med_mbps": g["rate_mbps"].median() if "rate_mbps" in g else pd.NA,
            "mcs_mode": mode_or_na(g["mcs"]) if "mcs" in g else pd.NA,
            "nss_mode": mode_or_na(g["nss"]) if "nss" in g else pd.NA,
            "rssi_med_dbm": g["rssi_dbm"].median() if "rssi_dbm" in g else pd.NA,
            "freq_mhz": mode_or_na(g["freq_mhz"]) if "freq_mhz" in g else pd.NA,
        }
        rows.append(r)
    return pd.DataFrame(rows)


def timeseries(air):
    up = air[air["is_test_data"]].copy()
    up["second"] = (up["t_rel"] // 1).astype(int)
    ts = up.groupby(["flag", "run", "second"]).agg(frames=("frame", "size"), bytes=("frame_len", "sum"))
    ts["mbps"] = ts["bytes"] * 8 / 1e6
    ts = ts.reset_index()
    # the last second of each run is only partly filled -> drop it so the line doesn't fake a drop
    last = ts.groupby(["flag", "run"])["second"].transform("max")
    return ts[ts["second"] < last]


def evidence(air, addba, wire):
    """Frame numbers worth opening in Wireshark for the annotated packet table."""
    rows = []
    for (flag, run), g in air.groupby(["flag", "run"]):
        f = g["file"].iat[0]
        iperf = g["is_iperf"]                                      # iperf3-size frames only
        picks = [("first iperf3 data frame phone->AP (TID in clear, payload CCMP-encrypted)",
                  g[iperf & (g["retry"].fillna(0) == 0)]),
                 ("first iperf3 retransmission (Retry bit = 1, same seq as original)", g[iperf & (g["retry"] == 1)]),
                 ("first other-size phone->AP frame - NOT iperf3 data (e.g. control connection)",
                  g[g["is_test_data"] & ~g["is_iperf"]]),
                 ("first AP->phone QoS Data - NOT test traffic, TID chosen by the AP",
                  g[(g["direction"] == "ap->phone") & (g["subtype"] == 0x28)]),
                 ("first QoS Null (no payload, protected = 0)", g[g["subtype"] == 0x2c])]
        for what, sub in picks:
            if len(sub):
                x = sub.iloc[0]
                rows.append({"flag": flag, "run": run, "file": f, "frame": x["frame"], "what": what,
                             "ta": x["ta"], "ra": x["ra"], "tid": x["tid"], "protected": x["protected"],
                             "retry": x["retry"], "frame_len": x["frame_len"]})
    if len(addba):
        for (flag, run), g in addba.groupby(["flag", "run"]):
            for _, x in g.drop_duplicates(["action", "tid", "from"]).iterrows():
                rows.append({"flag": flag, "run": run, "file": x["file"], "frame": x["frame"],
                             "what": f"{x['action']} from {x['from']} (names TID in clear)",
                             "ta": x["ta"], "ra": x["ra"], "tid": x["tid"], "protected": x["protected"]})
    if len(wire):
        for (flag, run), g in wire[wire["is_test_data"]].groupby(["flag", "run"]):
            x = g.iloc[0]
            rows.append({"flag": flag, "run": run, "file": x["file"], "frame": x["frame"],
                         "what": f"first wired iperf3 packet, ToS 0x{int(x['tos']):02x} = DSCP {int(x['dscp'])}",
                         "ta": x["src_mac"], "ra": x["dst_mac"]})
    ev = pd.DataFrame(rows).sort_values(["flag", "run", "file", "frame"])
    for c in ("frame", "tid", "protected", "retry", "frame_len"):
        if c in ev:
            ev[c] = ev[c].astype("Int64")
    return ev


# ---------------------------------------------------------------- plots ---
def make_plots(air, beh, ts, outdir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    os.makedirs(outdir, exist_ok=True)
    INK, INK2, GRID = "#1f1f1f", "#6b6b6b", "#e6e6e6"
    SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"]  # fixed order
    flags = sorted(air["flag"].unique())
    color = {f: SERIES[i % len(SERIES)] for i, f in enumerate(flags)}  # colour follows the flag
    plt.rcParams.update({"font.size": 10, "text.color": INK, "axes.labelcolor": INK2,
                         "xtick.color": INK2, "ytick.color": INK2, "axes.edgecolor": GRID,
                         "axes.spines.top": False, "axes.spines.right": False,
                         "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
                         "axes.axisbelow": True, "legend.frameon": False})
    up = air[air["is_test_data"]]
    order = sorted(up.groupby(["flag", "run"]).groups.keys())
    labels = [f"{f} r{r}" for f, r in order]

    # 1. TID share per run (sequential, one hue)
    share = (up.groupby(["flag", "run"])["tid"].value_counts(normalize=True)
             .unstack(fill_value=0).reindex(columns=range(8), fill_value=0).reindex(order).fillna(0).astype(float))
    fig, ax = plt.subplots(figsize=(7, 0.45 * len(order) + 1.4))
    from matplotlib.colors import LinearSegmentedColormap
    cmap = LinearSegmentedColormap.from_list("blue", ["#ffffff", "#cce3fd", "#338ced", "#0e3d7e"])
    ax.imshow(share.values, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(8), [str(t) for t in range(8)])
    ax.set_yticks(range(len(order)), labels)
    ax.set_xlabel("802.11 QoS TID (read from the unencrypted MAC header)")
    ax.grid(False)
    for (i, j), v in pd.DataFrame(share.values).stack().items():
        if v >= 0.005:
            ax.text(j, i, f"{v:.0%}", ha="center", va="center", fontsize=8,
                    color="#ffffff" if v > 0.6 else INK)
    ax.set_title("Share of phone→AP data frames per TID", loc="left", fontsize=11)
    fig.tight_layout(); fig.savefig(os.path.join(outdir, "tid_share.png"), dpi=160); plt.close(fig)

    def per_run_bar(col, ylabel, title, fname, fmt="{:.1%}"):
        b = beh.set_index(["flag", "run"]).reindex(order)
        fig, ax = plt.subplots(figsize=(7, 3.2))
        x = range(len(order))
        ax.bar(x, b[col].astype(float), width=0.6, color=[color[f] for f, _ in order],
               edgecolor="white", linewidth=2)
        for i, v in zip(x, b[col].astype(float)):
            if pd.notna(v):
                ax.text(i, v, fmt.format(v), ha="center", va="bottom", fontsize=8, color=INK2)
        ax.set_xticks(list(x), labels); ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left", fontsize=11)
        fig.tight_layout(); fig.savefig(os.path.join(outdir, fname), dpi=160); plt.close(fig)

    per_run_bar("retry_rate", "retry rate", "Retry flag rate, phone→AP QoS Data", "retry_rate.png")
    per_run_bar("throughput_mbps", "Mbit/s", "Throughput seen over the air", "throughput_bar.png",
                fmt="{:.1f}")

    def per_run_box(values_fn, ylabel, title, fname, log=False):
        data = [values_fn(up[(up["flag"] == f) & (up["run"] == r)]) for f, r in order]
        fig, ax = plt.subplots(figsize=(7, 3.4))
        kw = dict(showfliers=False, patch_artist=True, widths=0.5,
                  medianprops={"color": INK, "linewidth": 1.5},
                  whiskerprops={"color": INK2}, capprops={"color": INK2})
        try:                                   # matplotlib >= 3.9
            bp = ax.boxplot(data, tick_labels=labels, **kw)
        except TypeError:                      # older matplotlib
            bp = ax.boxplot(data, labels=labels, **kw)
        for patch, (f, _) in zip(bp["boxes"], order):
            patch.set_facecolor(color[f]); patch.set_alpha(0.85); patch.set_edgecolor("white")
        if log:
            ax.set_yscale("log")
        ax.set_ylabel(ylabel); ax.set_title(title, loc="left", fontsize=11)
        fig.tight_layout(); fig.savefig(os.path.join(outdir, fname), dpi=160); plt.close(fig)

    per_run_box(lambda d: (d.sort_values("time")["time"].diff().dropna() * 1000).clip(lower=1e-3),
                "ms (log scale)", "Inter-arrival time between phone→AP data frames",
                "interarrival.png", log=True)
    per_run_box(lambda d: d["frame_len"].dropna().astype(float), "bytes",
                "Frame length, phone→AP data frames", "frame_length.png")
    if "rssi_dbm" in up and up["rssi_dbm"].notna().any():
        per_run_box(lambda d: d["rssi_dbm"].dropna(), "dBm", "RSSI at the sniffer", "rssi.png")
    if "rate_mbps" in up and up["rate_mbps"].notna().any():
        per_run_box(lambda d: d["rate_mbps"].dropna(), "Mbit/s", "PHY data rate", "data_rate.png")

    # throughput over time: colour = flag, line style = run
    fig, ax = plt.subplots(figsize=(7, 3.4))
    styles = ["-", "--", ":", "-."]
    for f, r in order:
        d = ts[(ts["flag"] == f) & (ts["run"] == r)]
        ax.plot(d["second"], d["mbps"], color=color[f], linewidth=2,
                linestyle=styles[(r - 1) % len(styles)], label=f"{f} run {r}")
    ax.set_xlabel("seconds since first frame"); ax.set_ylabel("Mbit/s")
    ax.set_title("Traffic volume over time (phone→AP, per second)", loc="left", fontsize=11)
    ax.legend(ncol=4, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.2))
    fig.tight_layout(); fig.savefig(os.path.join(outdir, "throughput_time.png"), dpi=160); plt.close(fig)


# ----------------------------------------------------------------- main ---
def main():
    global TSHARK
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", required=True, help="folder with all the pcap files")
    ap.add_argument("--phone-mac", help="phone Wi-Fi MAC (optional, auto-detected otherwise)")
    ap.add_argument("--port", type=int, default=5201)
    ap.add_argument("--flag-tos", help="e.g. vo=0xb8,vi=0x80,be=0,bk=0x20")
    ap.add_argument("--out", default="results")
    ap.add_argument("--tshark", help="full path to tshark if it isn't found automatically")
    ap.add_argument("--no-plots", action="store_true")
    a = ap.parse_args()

    TSHARK = find_tshark(a.tshark)
    print(f"using tshark: {TSHARK}")
    os.makedirs(a.out, exist_ok=True)
    phone_mac = a.phone_mac.lower() if a.phone_mac else None
    flag_tos = {}
    if a.flag_tos:
        for item in a.flag_tos.split(","):
            k, v = item.split("=")
            flag_tos[k.strip().lower()] = int(v, 0)

    air_parts, wire_parts, addba_parts = [], [], []
    for name in sorted(os.listdir(a.dir)):
        m = NAME_RE.match(name)
        if not m:
            if name.lower().endswith((".pcap", ".pcapng")):
                print(f"[skip] {name}: name doesn't match <flag>_<run>_<air|wire>.pcap")
            continue
        flag, run, side = m["flag"].lower(), int(m["run"]), m["side"].lower()
        path = os.path.join(a.dir, name)

        def label(df):
            df.insert(0, "file", name); df.insert(0, "run", run); df.insert(0, "flag", flag)
            if flag in flag_tos:
                df.insert(3, "tos_sent", flag_tos[flag]); df.insert(4, "dscp_sent", flag_tos[flag] // 4)
            return df

        if side in ("air", "wifi"):
            df, mac, others = process_air(path, phone_mac)
            n = int(df["is_test_data"].sum()) if len(df) else 0
            note = f", {others} frames of other stations dropped" if others else ""
            print(f"[air ] {name:26s} {len(df):7d} phone frames, {n:7d} phone->AP data  phone={mac}{note}")
            if len(df):
                air_parts.append(label(df))
            ba = process_addba(path, mac)
            if len(ba):
                print(f"       {len(ba)} Block Ack action frames: "
                      + ", ".join(f"{k}={v}" for k, v in ba["action"].value_counts().items()))
                addba_parts.append(label(ba))
        else:
            df = process_wire(path, a.port)
            n = int(df["is_test_data"].sum()) if len(df) else 0
            print(f"[wire] {name:26s} {len(df):7d} packets, {n:6d} iperf3 UDP data")
            if len(df):
                wire_parts.append(label(df))

    if not air_parts and not wire_parts:
        sys.exit("no matching capture files found")

    keys = ["flag", "run"]
    air = pd.concat(air_parts, ignore_index=True) if air_parts else pd.DataFrame()
    wire = pd.concat(wire_parts, ignore_index=True) if wire_parts else pd.DataFrame()
    addba = pd.concat(addba_parts, ignore_index=True) if addba_parts else pd.DataFrame()
    out = lambda f: os.path.join(a.out, f)
    air.to_csv(out("frames_air.csv"), index=False)
    wire.to_csv(out("frames_wire.csv"), index=False)
    addba.to_csv(out("addba.csv"), index=False)
    pd.set_option("display.width", 220)
    compare = []

    if len(air):
        up = air[air["is_test_data"]]
        air_sum = up.groupby(keys + ["tid"]).size().rename("frames").reset_index()
        air_sum.to_csv(out("air_summary.csv"), index=False)
        print("\n== AIR: phone -> AP data frames per flag / run / TID ==")
        print(air_sum.pivot_table(index=keys, columns="tid", values="frames", fill_value=0).astype(int))
        beh = behaviour(air)
        beh.to_csv(out("behaviour.csv"), index=False)
        print("\n== AIR: MAC-layer behaviour per flag / run ==")
        show = ["flag", "run", "frames_original", "retry_rate", "tids_seen", "protected_share",
                "interarrival_med_ms", "len_med", "throughput_mbps", "rate_med_mbps", "rssi_med_dbm"]
        print(beh[[c for c in show if c in beh]].round(3).to_string(index=False))
        ts = timeseries(air)
        ts.to_csv(out("timeseries.csv"), index=False)
        big = up[up["is_iperf"]]              # iperf3-size frames = the iperf3 packets themselves
        compare.append(up.groupby(keys).agg(
            air_frames=("tid", "size"), tid_main=("tid", mode_or_na),
            tid_share=("tid", lambda s: s.value_counts(normalize=True).iat[0] if s.notna().any() else pd.NA)))
        compare.append(big.groupby(keys).agg(
            air_iperf_frames=("tid", "size"),
            tid_share_iperf=("tid", lambda s: s.value_counts(normalize=True).iat[0] if s.notna().any() else pd.NA)))

    if len(wire):
        data = wire[wire["is_test_data"]]
        wire_sum = data.groupby(keys + ["dscp"]).size().rename("packets").reset_index()
        wire_sum.to_csv(out("wire_summary.csv"), index=False)
        print("\n== WIRE: iperf3 UDP packets per flag / run / DSCP ==")
        print(wire_sum.pivot_table(index=keys, columns="dscp", values="packets", fill_value=0).astype(int))
        compare.append(data.groupby(keys).agg(
            wire_pkts=("dscp", "size"),
            tos_main=("tos", lambda s: f"0x{int(mode_or_na(s)):02x}" if s.notna().any() else pd.NA),
            dscp_main=("dscp", mode_or_na),
            dscp_share=("dscp", lambda s: s.value_counts(normalize=True).iat[0] if s.notna().any() else pd.NA)))

    cmp_df = pd.concat(compare, axis=1)
    if flag_tos:
        cmp_df.insert(0, "tos_sent", [f"0x{flag_tos[f]:02x}" if f in flag_tos else pd.NA
                                      for f in cmp_df.index.get_level_values("flag")])
    if "dscp_main" in cmp_df:
        d = cmp_df["dscp_main"]
        cmp_df["tid_if_dscp_div8"] = d.map(lambda v: int(v) // 8 if pd.notna(v) else pd.NA)
        cmp_df["tid_if_rfc8325"] = d.map(lambda v: RFC8325.get(int(v), int(v) // 8) if pd.notna(v) else pd.NA)
    if {"air_frames", "wire_pkts"} <= set(cmp_df.columns):
        cmp_df["air/wire"] = (cmp_df["air_iperf_frames"] / cmp_df["wire_pkts"]).round(2)
    cmp_df.to_csv(out("compare.csv"))
    print("\n== per flag / run: TID on air vs DSCP on wire ==")
    print(cmp_df.to_string())

    if len(air):
        ev = evidence(air, addba, wire)
        ev.to_csv(out("evidence_frames.csv"), index=False)
        print(f"\n{len(ev)} example frames listed in evidence_frames.csv (open them in Wireshark: Ctrl+G)")
        if not a.no_plots:
            try:
                make_plots(air, beh, ts, out("plots"))
                print(f"plots written to {out('plots')}")
            except ImportError:
                print("[warn] matplotlib not installed - skipped plots (pip install matplotlib)")
    print(f"\nall output in {os.path.abspath(a.out)}")


if __name__ == "__main__":
    main()
