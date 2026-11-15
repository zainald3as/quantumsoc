# ---- PART 1: load the data ----
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

df = pd.read_csv("benchmark_20261115_094417.csv")
order = ["Classical", "Post-Quantum", "Hybrid"]
colors = {"Classical": "#7a7a7a", "Post-Quantum": "#2f6db5", "Hybrid": "#7b4fb0"}
print(df.groupby("config")["latency_ms"].median())

# ---- PART 2: figure + latency box plot ----
sns.set_theme(style="whitegrid", font="Times New Roman", font_scale=1.1)
fig, axes = plt.subplots(1, 3, figsize=(15, 5))

ax = axes[0]
sns.boxplot(data=df, x="config", y="latency_ms", order=order,
            hue="config", palette=colors, legend=False, width=0.55, ax=ax)
ax.set_title("(a) Handshake latency (100 runs each)", fontweight="bold")
ax.set_xlabel("")
ax.set_ylabel("Latency (ms)")

# ---- PART 3: data exchanged per handshake ----
sizes = df.groupby("config")[["hs_bytes_read", "hs_bytes_written"]].mean().reindex(order)
ax = axes[1]
x = range(len(order))
w = 0.38
received = ax.bar([i - w/2 for i in x], sizes["hs_bytes_read"], w,
                  color=[colors[c] for c in order], label="Received by client")
sent = ax.bar([i + w/2 for i in x], sizes["hs_bytes_written"], w,
              color=[colors[c] for c in order], alpha=0.45, hatch="//", label="Sent by client")
ax.bar_label(received, fmt="{:,.0f}", padding=3)
ax.bar_label(sent, fmt="{:,.0f}", padding=3)
ax.set_xticks(list(x))
ax.set_xticklabels(order)
ax.set_title("(b) Data exchanged per handshake", fontweight="bold")
ax.set_ylim(0, 13500)
ax.set_ylabel("Bytes")
ax.legend(loc="upper left", frameon=False)

# ---- PART 4: certificate and public key size ----
algs = ["RSA-2048", "ML-DSA-65"]
cert_size = [785, 5514]
key_size = [294, 1974]
ax = axes[2]
cert = ax.bar([0 - w/2, 1 - w/2], cert_size, w, color=["#7a7a7a", "#2f6db5"], label="Certificate")
key = ax.bar([0 + w/2, 1 + w/2], key_size, w, color=["#7a7a7a", "#2f6db5"],
             alpha=0.45, hatch="//", label="Public key")
ax.bar_label(cert, fmt="{:,.0f}", padding=3)
ax.bar_label(key, fmt="{:,.0f}", padding=3)
ax.set_xticks([0, 1])
ax.set_xticklabels(algs)
ax.set_title("(c) Certificate and public key size", fontweight="bold")
ax.set_ylim(0, 6800)
ax.set_ylabel("Bytes")
ax.legend(loc="upper left", frameon=False)

# ---- SAVE (keep this at the very bottom) ----
plt.tight_layout()
plt.savefig("Figure22_benchmark.png", dpi=300)
print("Chart saved as Figure22_benchmark.png")
plt.show()
