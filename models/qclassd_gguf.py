# GGUF twin of qclassd.py: same HTTP API (/classify, /load), but the model runs in llama.cpp's llama-server, so
# GGUF-only models (MLX can't read GGUF) can be scored. Used by the fairness round for the GGUF pair
# (base Qwen3.5-4B Q8_0 vs its security fine-tune Q8_0: same runtime, same quantization -> only the training differs).
# Prompt text is built exactly as in qclassd.py (same system line, menus, example turns, chat template via the base
# model's tokenizer); the answer is read from llama-server's top-N next-token probabilities.
#   python qclassd_gguf.py <model.gguf> 8097 127.0.0.1,10.0.12.1,...   (run with the mlx-lm venv python: has transformers)
# LLAMA_URL=http://127.0.0.1:8190 PAR=8: use an already-running llama-server (e.g. the B60 box's Docker SYCL build)
#   instead of starting one, and send each request's texts in PAR parallel slots (match llama-server -np).
# OPENAI=1 with LLAMA_URL: the backend is an OpenAI-compatible server (vLLM): /v1/completions, top-20 logprobs.
import json, math, os, socketserver, subprocess, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from transformers import AutoTokenizer

MODEL = sys.argv[1] if __name__ == "__main__" else None  # also imported by qclassd.py for /load of a .gguf
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8097
BIND = (sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1").split(",")
TEMPLATE = "mlx-community/Qwen3.5-4B-4bit"  # chat template + tokenizer of the GGUF pair's shared base model
BACKEND = 8190  # llama-server, localhost only
URL = os.environ.get("LLAMA_URL") or f"http://127.0.0.1:{BACKEND}"
PAR = int(os.environ.get("PAR", "1"))
OPENAI = os.environ.get("OPENAI") == "1"
SYSTEM = "You are a classifier. Answer with exactly one option token and nothing else."  # = qclassd.py
MARK = "<<<TEXT>>>"
MIN_COVERAGE = 0.05
tok = AutoTokenizer.from_pretrained(TEMPLATE)
LOCK = threading.Lock()
server = None


def start(path):
    global server, MODEL
    if os.environ.get("LLAMA_URL"):  # external server: nothing to launch, the model is whatever it serves
        MODEL = path
        return
    if server:
        server.terminate(); server.wait()
    server = subprocess.Popen(["/opt/homebrew/bin/llama-server", "-m", path, "--host", "127.0.0.1", "--port", str(BACKEND), "-c", "8192",
                               "-ngl", "99", "-np", "1"], stdout=subprocess.DEVNULL, stderr=open("/tmp/llama-server.log", "w"))
    for _ in range(300):
        try:
            if json.load(urllib.request.urlopen(f"http://127.0.0.1:{BACKEND}/health", timeout=2)).get("status") == "ok":
                break
        except Exception:
            pass
        time.sleep(1)
    else:
        raise RuntimeError(f"llama-server didn't come up for {path}: see /tmp/llama-server.log")
    MODEL = path


def prompt_parts(question, options, menu_id, examples):  # identical wording to qclassd.prefix_for
    if options:
        codes, labels = [chr(ord("A") + i) for i in range(len(options))], list(options)
        menu = "Options: " + ", ".join(f"{c}={l}" for c, l in zip(codes, labels)) + ". Reply with only the letter."
    elif menu_id == "W":
        codes, labels, menu = ["yes", "no"], ["yes", "no"], "Reply yes or no."
    else:
        codes, labels, menu = ["1", "0"], ["yes", "no"], "Reply 1 for yes or 0 for no."
    turn = lambda text: {"role": "user", "content": f"Question: {question}\n{menu}\n\nText:\n{text}"}
    msgs = [{"role": "system", "content": SYSTEM}]
    for text, label in examples or []:
        msgs += [turn(text), {"role": "assistant", "content": codes[labels.index(label)]}]
    msgs.append(turn(MARK))
    pre, post = tok.apply_chat_template(msgs, add_generation_prompt=True, enable_thinking=False, tokenize=False).split(MARK)
    return pre, post, codes, labels


def classify_one(text, parts):
    pre, post, codes, labels = parts
    if OPENAI:  # vLLM: same prompt text, top-20 next-token logprobs
        body = {"model": MODEL, "prompt": pre + text + post, "max_tokens": 1, "logprobs": 20, "temperature": 0}
        d = json.load(urllib.request.urlopen(urllib.request.Request(f"{URL}/v1/completions", json.dumps(body).encode(),
                                             {"Content-Type": "application/json"}), timeout=600))
        top = {t: math.exp(lp) for t, lp in d["choices"][0]["logprobs"]["top_logprobs"][0].items()}
        p = [top.get(c, 0.0) for c in codes]
        cov = sum(p)
        if cov < MIN_COVERAGE:  # neither answer token among the top tokens: no answer, not 0.5 (V6 A3)
            return {"probs": None, "coverage": cov}
        return {"probs": {l: v / cov for l, v in zip(labels, p)}, "coverage": cov}
    body = {"prompt": pre + text + post, "n_predict": 1, "n_probs": 50, "temperature": 0, "cache_prompt": True}
    d = json.load(urllib.request.urlopen(urllib.request.Request(f"{URL}/completion",
                                         json.dumps(body).encode(), {"Content-Type": "application/json"}), timeout=600))
    first = d["completion_probabilities"][0]
    top = {e["token"]: math.exp(e["logprob"]) for e in first.get("top_logprobs", [])} if "top_logprobs" in first else \
          {e["tok_str"]: e["prob"] for e in first.get("probs", [])}  # older llama-server format
    p = [top.get(c, 0.0) for c in codes]  # exact token text, like qclassd's first-token ids (no leading space)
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
            with LOCK:
                if req["model"] != MODEL:
                    start(req["model"])
            return self.reply({"model": MODEL})
        t0 = time.time()
        parts = prompt_parts(req["question"], req.get("options"), req.get("menu", "D"), req.get("examples"))
        if PAR > 1:  # llama-server batches concurrent slots on the GPU
            with ThreadPoolExecutor(PAR) as ex:
                results = list(ex.map(lambda t: classify_one(t, parts), req["texts"]))
        else:
            with LOCK:  # one request at a time, like qclassd's GPU lock
                results = [classify_one(t, parts) for t in req["texts"]]
        self.reply({"results": results, "ms": round(1000 * (time.time() - t0), 1), "model": MODEL})

    def reply(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    start(MODEL)
    print(f"qclassd_gguf: {MODEL} on {', '.join(BIND)} port {PORT}", flush=True)

    class Server(ThreadingHTTPServer):
        request_queue_size = 16
        daemon_threads = True

        def server_bind(self):  # skip the reverse-DNS lookup (see qclassd.py)
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]

    servers = [Server((addr, PORT), H) for addr in BIND]
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers[0].serve_forever()
