"""Create publication-ready figures from saved measurements, not synthetic data."""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import ScalarFormatter

BASE=Path("results")
FIG=Path("figures")
FIG.mkdir(exist_ok=True)
with (BASE/"benchmark_summary.csv").open() as f:
    data=list(csv.DictReader(f))
with (BASE/"overhead.csv").open() as f:
    sizes=list(csv.DictReader(f))
modes=["CBC","GCM","CBC-HMAC"]
colors={"CBC":"#427AA1","GCM":"#16856B","CBC-HMAC":"#B86B30"}
markers={"CBC":"o","GCM":"s","CBC-HMAC":"^"}
plt.rcParams.update({"font.size":10,"axes.spines.top":False,"axes.spines.right":False,"figure.dpi":160})
labels=["1 KiB","10 KiB","100 KiB","1 MiB","10 MiB","100 MiB"]
for direction in ("encrypt","decrypt"):
    fig, ax=plt.subplots(figsize=(7.2,4.0),layout="constrained")
    for mode in modes:
        r=[x for x in data if x["mode"]==mode and x["direction"]==direction]
        ax.plot(labels,[float(x["median_ms"]) for x in r],label=mode,marker=markers[mode],color=colors[mode])
    ax.set_yscale("log")
    ax.set(ylabel="Median latency (ms, log scale)",xlabel="Plaintext size")
    ax.grid(axis="y",alpha=.25,which="both")
    ax.legend(frameon=False)
    fig.savefig(FIG/f"{direction}_latency.png",dpi=200)
    plt.close(fig)
fig, axs=plt.subplots(1,2,figsize=(10,4.1),layout="constrained",sharey=False)
for ax,direction in zip(axs,("encrypt","decrypt")):
    for mode in modes:
        r=[x for x in data if x["mode"]==mode and x["direction"]==direction]
        ax.plot(labels,[float(x["median_mib_s"]) for x in r],label=mode,marker=markers[mode],color=colors[mode])
    ax.set(title=direction.capitalize(),ylabel="Throughput (MiB/s)",xlabel="Plaintext size")
    ax.tick_params(axis="x",rotation=28)
    ax.grid(axis="y",alpha=.25)
axs[0].legend(frameon=False)
fig.savefig(FIG/"throughput.png",dpi=200)
plt.close(fig)
fig,ax=plt.subplots(figsize=(7.0,3.9),layout="constrained")
for m in modes:
    r=[x for x in sizes if x["mode"]==m and int(x["plain_bytes"])<=33]
    ax.plot([int(x["plain_bytes"]) for x in r],[int(x["overhead_bytes"]) for x in r],label=m,marker=markers[m],color=colors[m],linestyle="--")
ax.set(xlabel="Plaintext length (bytes; sampled lengths)",ylabel="Packet overhead (bytes)")
ax.grid(axis="y",alpha=.25)
ax.legend(frameon=False)
fig.savefig(FIG/"overhead.png",dpi=200)
plt.close(fig)
print("Saved 4 figures")
