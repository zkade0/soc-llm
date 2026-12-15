import os as _os, sys as _sys  # repo layout: sibling modules live in pipeline/, models/, experiments/, analysis/
_sys.path[:0] = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), _d)
                 for _d in ("pipeline", "models", "experiments", "analysis")]
# Fast one-token classifier server (runs on each Mac via qclass.sh; mlx-lm venv python).
# Why not mlx_lm.server: it re-reads the whole prompt every request (~250 ms), because Qwen3.5's linear-attention
# cache can't be trimmed back to a shared prefix. Here the shared part (system prompt + question + options) is
# computed once per question and deep-copied per text, so only the text itself is read: ~110 ms on an M2 Pro.
# Batching doesn't help: prefill is compute-bound (~300-350 tok/s for 4B on an M2 Pro), and padding events to the
# longest in a batch made it worse (423 ms/event unbatched vs 696 ms at 8). So: accept many concurrent requests
# (threaded server), run them one at a time on the GPU (lock).
#   POST /classify {"question": str, "options": null | [labels], "texts": [str, ...],
#                   "menu": "D" (default: 1/0) | "W" (yes/no words; only when options is null),
#                   "examples": [[text, label], ...] (optional few-shot turns; label = "yes"/"no" or one of options)}
#   -> {"results": [{"probs": {label: p}, "coverage": c}, ...], "ms": total, "model": name}
#   POST /load {"model": "mlx-community/..." or a local path; a *.gguf path runs in llama.cpp via qclassd_gguf.py,
#               "kv_bits": null | 8 | 4 (optional, RQ2: quantize the KV cache; MLX models only; default null = full)}
#   -> swap models in place (no SSH needed: bakeoff queue on
#   mac1 switches all three Macs over Thunderbolt). Blocks until loaded; classify requests wait meanwhile.
import copy, gc, json, socketserver, sys, threading, time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import mlx.core as mx
from mlx_lm import load
from mlx_lm.models.cache import make_prompt_cache

MODEL = sys.argv[1] if len(sys.argv) > 1 else "mlx-community/Qwen3.5-4B-4bit"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8097
# listen addresses: localhost (for SSH tunnels) plus optionally this Mac's Thunderbolt IP, so the streamer on mac1 can
# reach mac2/mac3 over the point-to-point TB links (not reachable from the LAN)
BIND = (sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1").split(",")
SYSTEM = "You are a classifier. Answer with exactly one option token and nothing else."
MARK = "<<<TEXT>>>"
MIN_COVERAGE = 0.05
KV_BITS = None  # RQ2: None = full-precision KV cache (production); 8 / 4 = quantized KV (mlx_lm QuantizedKVCache)
KV_GROUP = 64
PREFILL_OVER = 2048   # texts longer than this go through the model in chunks of PREFILL_CHUNK tokens, so memory grows
PREFILL_CHUNK = 512   # with the KV cache (+ chunk x context scores), not a full L x L attention matrix (16k tokens
                      # unchunked asked Metal for 36.7 GB in RQ2 run 1); shorter texts (all production ones) unchanged
model, tok = load(MODEL)
G = None  # qclassd_gguf module while a GGUF model is being served (llama.cpp backend), else None
GPU = threading.Lock()
def peak_gb():  # peak Metal memory since the last reset (RQ2 reports it)
    f = getattr(mx, "get_peak_memory", None) or mx.metal.get_peak_memory
    return round(f() / 1e9, 3)


def reset_peak():
    (getattr(mx, "reset_peak_memory", None) or mx.metal.reset_peak_memory)()


def kv_quantize(cache):
    """Quantize the attention layers' KV caches (layers without to_quantized, e.g. Qwen3.5's linear-attention state,
    stay as they are). Done right after the shared prefix, so prefix and text are both held quantized."""
    if not KV_BITS:
        return cache
    return [c.to_quantized(group_size=KV_GROUP, bits=KV_BITS) if hasattr(c, "to_quantized") else c for c in cache]


prefixes = OrderedDict()  # (question, options, menu, examples) -> (cache after the shared prefix, suffix, token ids, labels)


def prefix_for(question, options, menu_id="D", examples=()):
    examples = tuple(tuple(e) for e in examples or ())
    key = (question, tuple(options) if options else None, menu_id, examples)
    if key in prefixes:
        prefixes.move_to_end(key)
        return prefixes[key]
    if options:
        codes, labels = [chr(ord("A") + i) for i in range(len(options))], list(options)
        menu = "Options: " + ", ".join(f"{c}={l}" for c, l in zip(codes, labels)) + ". Reply with only the letter."
    elif menu_id == "W":
        codes, labels, menu = ["yes", "no"], ["yes", "no"], "Reply yes or no."
    else:
        codes, labels, menu = ["1", "0"], ["yes", "no"], "Reply 1 for yes or 0 for no."
    turn = lambda text: {"role": "user", "content": f"Question: {question}\n{menu}\n\nText:\n{text}"}  # question first
    msgs = [{"role": "system", "content": SYSTEM}]
    for text, label in examples:  # few-shot: prior turns answered with the menu's own answer token
        msgs += [turn(text), {"role": "assistant", "content": codes[labels.index(label)]}]
    msgs.append(turn(MARK))
    pre, post = tok.apply_chat_template(msgs, add_generation_prompt=True, enable_thinking=False, tokenize=False).split(MARK)
    cache = make_prompt_cache(model)
    mx.eval(model(mx.array(tok.encode(pre, add_special_tokens=False))[None], cache=cache))
    cache = kv_quantize(cache)
    mx.eval([c.state for c in cache])
    ids = [tok.encode(c, add_special_tokens=False)[0] for c in codes]
    prefixes[key] = (cache, post, ids, labels)
    if len(prefixes) > 32:
        prefixes.popitem(last=False)
    return prefixes[key]


def classify_one(text, entry):
    base, post, ids, labels = entry
    cache = copy.deepcopy(base)
    t = tok.encode(text + post, add_special_tokens=False)
    if len(t) > PREFILL_OVER:  # chunked prefill (RQ2 long-context arm); production texts never reach this
        while len(t) > PREFILL_CHUNK:
            model(mx.array(t[:PREFILL_CHUNK])[None], cache=cache)
            mx.eval([c.state for c in cache])
            t = t[PREFILL_CHUNK:]
    lg = model(mx.array(t)[None], cache=cache)[0, -1]
    p = mx.exp(lg - mx.logsumexp(lg))[mx.array(ids)].tolist()
    cov = sum(p)
    if cov < MIN_COVERAGE:  # neither answer token among the top tokens: no answer, not 0.5 (V6 A3)
        return {"probs": None, "coverage": cov}
    return {"probs": {l: v / cov for l, v in zip(labels, p)}, "coverage": cov}


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path not in ("/classify", "/load"):
            return self.send_error(404)
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/load":
            try:
                return self.reply(swap(req["model"], req.get("kv_bits")))
            except Exception as e:  # e.g. an architecture this mlx_lm can't quantize the KV of
                return self.reply({"error": f"{type(e).__name__}: {e}", "model": MODEL, "kv_bits": KV_BITS}, 500)
        t0 = time.time()
        with GPU:  # concurrent requests queue here; one forward pass at a time
            try:
                if G:
                    parts = G.prompt_parts(req["question"], req.get("options"), req.get("menu", "D"), req.get("examples"))
                    results = [G.classify_one(t, parts) for t in req["texts"]]
                else:
                    entry = prefix_for(req["question"], req.get("options"), req.get("menu", "D"), req.get("examples"))
                    results = [classify_one(t, entry) for t in req["texts"]]
            except Exception as e:  # e.g. Metal out of memory on a very long text (RQ2 long-context arm)
                gc.collect(); mx.clear_cache()
                return self.reply({"error": f"{type(e).__name__}: {e}", "model": MODEL, "kv_bits": KV_BITS,
                                   "peak_gb": peak_gb()}, 507)
        self.reply({"results": results, "ms": round(1000 * (time.time() - t0), 1), "model": MODEL,
                    "kv_bits": KV_BITS, "peak_gb": peak_gb()})

    def reply(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def swap(name, kv_bits=None):
    global model, tok, MODEL, G, KV_BITS
    with GPU:
        kv_bits = int(kv_bits) if kv_bits else None
        if kv_bits != KV_BITS:
            if G or name.endswith(".gguf"):
                raise ValueError("kv_bits is only supported for MLX models")
            KV_BITS = kv_bits; prefixes.clear()  # cached prefixes were built at the old KV precision
        if name != MODEL:
            t0 = time.time()
            model = tok = None; prefixes.clear(); gc.collect(); mx.clear_cache()  # free the old one first: 16 GB Macs
            if G and G.server:
                G.server.terminate(); G.server.wait(); G.server = None
            if name.endswith(".gguf"):  # llama.cpp backend (same prompt text, same API)
                import qclassd_gguf as G
                G.start(name); MODEL = name
            else:
                G = None
                model, tok = load(name); MODEL = name
                classify_one("warm up", prefix_for("warm-up", None))
            print(f"qclassd: now serving {name} ({time.time() - t0:.0f}s to load)", flush=True)
        if KV_BITS:  # prove the quantized path works now, not halfway through a run
            prefixes.clear(); classify_one("warm up", prefix_for("warm-up", None))
        reset_peak()  # after load + warm-up: peak_gb then reflects weights + caches while classifying
        print(f"qclassd: kv_bits={KV_BITS}", flush=True)
    return {"model": MODEL, "kv_bits": KV_BITS}


if __name__ == "__main__":
    prefix_for("warm-up", None); classify_one("warm up", prefix_for("warm-up", None))
    print(f"qclassd: {MODEL} on {', '.join(BIND)} port {PORT}", flush=True)
    class Server(ThreadingHTTPServer):
        request_queue_size = 16  # listen backlog (set before bind): 8+ clients can connect at once
        daemon_threads = True

        def server_bind(self):  # skip HTTPServer's socket.getfqdn(): a reverse-DNS lookup that hangs when DNS is down
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]

    servers = [Server((addr, PORT), H) for addr in BIND]
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers[0].serve_forever()
