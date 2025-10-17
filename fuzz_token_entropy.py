#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fuzz_token_entropy.py

Fuzzer de URL com manipulação de entropia do token.
- Gera tokens em diferentes modos: low, medium, high, structured, sweep
- Mede entropia por token (Shannon) e entropia teórica (log2(|alfabeto|)*len)
- Injeta o token em {TOKEN} na URL, headers e/ou body
- Controle de taxa (RPS), concorrência, timeout, retries
- Exporta CSV com (token, entropy, status, ms, bytes, url_final)

USO BÁSICO:
  python fuzz_token_entropy.py \
    --url "https://alvo.tld/api?token={TOKEN}" \
    --mode high --count 200 --rps 5 --concurrency 10 \
    --i-understand-authorized --out resultados.csv

DRY-RUN (sem requests; apenas gera e mede entropia):
  python fuzz_token_entropy.py --mode sweep --count 100 --dry-run

SUBSTITUIÇÕES EM BODY/HEADERS:
  --data '{"auth":"{TOKEN}"}' --header "X-Api-Key:{TOKEN}"

Por padrão: método GET. Para POST: --method POST
"""

import argparse, asyncio, aiohttp, time, json, csv, sys, math, random, string, base64, os
from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse

# ---------- Utilidades de Entropia ----------

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    # Frequência por símbolo
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = 0.0
    n = len(s)
    for count in freq.values():
        p = count / n
        ent -= p * math.log2(p)
    return ent * n / n  # entropia por token (não por símbolo)

def theoretical_entropy(alphabet_size: int, length: int) -> float:
    if alphabet_size <= 1 or length <= 0:
        return 0.0
    return length * math.log2(alphabet_size)

# ---------- Geração de Tokens ----------

ALPHABETS = {
    "digits": string.digits,
    "hex": "0123456789abcdef",
    "alnum": string.ascii_letters + string.digits,
    "base64url": string.ascii_letters + string.digits + "-_",
}

def rand_token(length: int, alphabet: str) -> str:
    return "".join(random.choice(alphabet) for _ in range(length))

def token_low() -> str:
    # Deliberadamente fraco: poucos símbolos, curto e com timestamp parcial
    base = rand_token(4, string.digits)  # 10^4 ≈ 13 bits
    suffix = str(int(time.time()))[-3:]  # 3 dígitos ~ 10 bits
    return base + suffix  # ~23 bits (aprox.)

def token_medium(length: int = 12, alphabet: str = ALPHABETS["alnum"]) -> str:
    return rand_token(length, alphabet)

def token_high(bytes_len: int = 24) -> str:
    # ~ base64url de os.urandom => alta entropia; 24 bytes ≈ 192 bits
    raw = os.urandom(bytes_len)
    return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")

def token_structured(prefix="usr", rand_len=10, include_ts=True, alphabet=ALPHABETS["alnum"]) -> str:
    core = rand_token(rand_len, alphabet)
    ts = f".t{int(time.time())}" if include_ts else ""
    return f"{prefix}.{core}{ts}"

def token_hex(bytes_len: int = 16) -> str:
    return os.urandom(bytes_len).hex()

def token_sweep():
    """
    Gera tokens com gradientes de entropia (curto/fraco -> longo/forte).
    """
    profiles = []
    # Baixa
    profiles.append(token_low())
    profiles.append(rand_token(6, "0123456789"))
    # Média
    profiles.append(token_medium(12))
    profiles.append(token_structured(prefix="id", rand_len=8, include_ts=True))
    # Alta
    profiles.append(token_hex(16))
    profiles.append(token_high(24))
    return profiles

def make_token_factory(mode: str, length: int, alphabet: str, bytes_len: int,
                       prefix: str, include_ts: bool, custom_alphabet: str):
    if custom_alphabet:
        alphabet = custom_alphabet

    if mode == "low":
        return lambda: token_low()
    elif mode == "medium":
        return lambda: token_medium(length=length or 12, alphabet=alphabet or ALPHABETS["alnum"])
    elif mode == "high":
        return lambda: token_high(bytes_len=bytes_len or 24)
    elif mode == "hex":
        return lambda: token_hex(bytes_len=bytes_len or 16)
    elif mode == "structured":
        return lambda: token_structured(prefix=prefix or "usr",
                                        rand_len=length or 10,
                                        include_ts=include_ts,
                                        alphabet=alphabet or ALPHABETS["alnum"])
    elif mode == "sweep":
        # retornamos um iterador finito; o chamador trata
        samples = token_sweep()
        it = iter(samples)
        return lambda: next(it)
    else:
        raise ValueError("Modo de entropia inválido.")

# ---------- Injeção de Token na Requisição ----------

def inject_token_in_url(url: str, token: str, param_name: str):
    if "{TOKEN}" in url:
        return url.replace("{TOKEN}", token)
    # senão, adiciona/atualiza query ?param_name=token
    parts = urlparse(url)
    qs = dict(parse_qsl(parts.query, keep_blank_values=True))
    qs[param_name] = token
    new_query = urlencode(qs, doseq=True)
    return urlunparse((parts.scheme, parts.netloc, parts.path, parts.params, new_query, parts.fragment))

def inject_token_in_headers(headers_list, token: str):
    headers = {}
    for h in headers_list or []:
        if ":" not in h:
            continue
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip().replace("{TOKEN}", token)
    return headers

def inject_token_in_data(data: str, token: str):
    if not data:
        return None, None
    # Pode ser JSON ou texto plano com placeholder
    txt = data.replace("{TOKEN}", token)
    try:
        return "json", json.loads(txt)
    except json.JSONDecodeError:
        return "data", txt

# ---------- Rate Limit / Execução ----------

class TokenBucket:
    def __init__(self, rate_per_sec: float, capacity: int = None):
        self.rate = rate_per_sec
        self.capacity = capacity or max(1, int(rate_per_sec))
        self.tokens = self.capacity
        self.updated = time.monotonic()

    async def wait(self):
        while True:
            now = time.monotonic()
            elapsed = now - self.updated
            self.updated = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            if self.tokens >= 1:
                self.tokens -= 1
                return
            # espera fração de segundo
            await asyncio.sleep(max(0.001, (1 - self.tokens) / self.rate))

async def do_request(sess, method, url, headers, payload_kind, payload, timeout_s, retries):
    last_exc = None
    for attempt in range(retries + 1):
        try:
            start = time.perf_counter()
            async with sess.request(method=method, url=url, headers=headers,
                                    json=(payload if payload_kind == "json" else None),
                                    data=(payload if payload_kind == "data" else None),
                                    timeout=timeout_s) as resp:
                body = await resp.read()
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                return resp.status, elapsed_ms, len(body)
        except Exception as e:
            last_exc = e
            await asyncio.sleep(0.2 * (attempt + 1))
    raise last_exc

async def worker(queue, bucket, sess, args, results):
    while True:
        item = await queue.get()
        if item is None:
            queue.task_done()
            return
        token = item["token"]
        e_meas = item["entropy_measured"]
        e_theo = item["entropy_theoretical"]
        url = inject_token_in_url(args.url, token, args.param_name)
        headers = inject_token_in_headers(args.header, token)
        payload_kind, payload = inject_token_in_data(args.data, token)

        await bucket.wait()
        try:
            status, ms, size = await do_request(sess, args.method, url, headers,
                                                payload_kind, payload, args.timeout, args.retries)
            results.append((token, e_meas, e_theo, status, ms, size, url))
        except Exception as e:
            results.append((token, e_meas, e_theo, f"ERR:{type(e).__name__}", -1, -1, url))
        finally:
            queue.task_done()

async def main_async(args):
    # Preparação de gerador
    alphabet = ALPHABETS.get(args.alphabet, None)
    token_factory = make_token_factory(args.mode, args.length, alphabet, args.bytes_len,
                                       args.prefix, args.include_ts, args.custom_alphabet)

    # Dry-run (gera e mostra entropias)
    if args.dry_run or not args.i_understand_authorized:
        n = args.count if args.mode != "sweep" else 6
        print("[*] DRY-RUN ativo (sem enviar requests). Gere e avalie entropias:")
        rows = []
        for i in range(n):
            try:
                t = token_factory()
            except StopIteration:
                break
            e_meas = shannon_entropy(t)
            # entropia teórica se alfabeto for conhecido e token “uniforme”
            alph = args.custom_alphabet or (alphabet if args.mode in ("medium","structured") else None)
            e_theo = theoretical_entropy(len(alph), len(t)) if alph else None
            rows.append((t, e_meas, e_theo))
        # imprime
        print("TOKEN, ENTROPIA_MEDIDA(bits), ENTROPIA_TEORICA(bits or -)")
        for t, em, et in rows:
            print(f"{t}, {em:.2f}, {et:.2f}" if et is not None else f"{t}, {em:.2f}, -")
        return

    # Execução real
    queue = asyncio.Queue()
    results = []
    # taxa e concorrência
    bucket = TokenBucket(args.rps) if args.rps > 0 else None

    conn = aiohttp.TCPConnector(limit=args.concurrency)
    timeout = aiohttp.ClientTimeout(total=None)
    async with aiohttp.ClientSession(connector=conn, timeout=timeout) as sess:
        # enfileira
        total = args.count if args.mode != "sweep" else 6
        for _ in range(total):
            try:
                t = token_factory()
            except StopIteration:
                break
            e_meas = shannon_entropy(t)
            alph = args.custom_alphabet or (alphabet if args.mode in ("medium","structured") else None)
            e_theo = theoretical_entropy(len(alph), len(t)) if alph else None
            await queue.put({"token": t, "entropy_measured": e_meas, "entropy_theoretical": e_theo})

        # inicia workers
        workers = []
        for _ in range(args.concurrency):
            w = asyncio.create_task(worker(queue, bucket or TokenBucket(10**9), sess, args, results))
            workers.append(w)

        # sentinelas
        for _ in range(args.concurrency):
            await queue.put(None)

        await queue.join()
        for w in workers:
            await w

    # resumo
    by_status = {}
    for _, _, _, st, _, _, _ in results:
        by_status[st] = by_status.get(st, 0) + 1
    print("[*] Distribuição de status:", by_status)

    # CSV
    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["token","entropy_measured_bits","entropy_theoretical_bits","status","elapsed_ms","bytes","final_url"])
            for r in results:
                w.writerow(r)
        print(f"[*] Salvo em: {args.out}")

def parse_args():
    p = argparse.ArgumentParser(description="Fuzzing de URL com manipulação de entropia do token.")
    p.add_argument("--url", required=False, help="URL contendo {TOKEN} ou param a ser adicionado (ex: https://site.tld/api?token={TOKEN})")
    p.add_argument("--param-name", default="token", help="Nome do parâmetro se {TOKEN} não estiver na URL (default: token)")
    p.add_argument("--method", default="GET", choices=["GET","POST","PUT","DELETE","PATCH"], help="Método HTTP (default GET)")
    p.add_argument("--header", action="append", help='Header(s) no formato "Chave:Valor". Aceita {TOKEN}. Pode repetir.')
    p.add_argument("--data", help="Body (JSON ou texto). Aceita {TOKEN}. Ex: '{\"auth\":\"{TOKEN}\"}'")

    p.add_argument("--mode", choices=["low","medium","high","hex","structured","sweep"], default="medium",
                   help="Perfil de entropia do token (default: medium)")
    p.add_argument("--alphabet", choices=list(ALPHABETS.keys()), default="alnum",
                   help="Alfabeto base p/ medium/structured (default: alnum)")
    p.add_argument("--custom-alphabet", default="", help="Alfabeto personalizado (sobrepõe --alphabet)")
    p.add_argument("--length", type=int, default=12, help="Comprimento p/ medium/structured (default: 12)")
    p.add_argument("--bytes-len", type=int, default=24, help="Bytes p/ high/hex (default: 24=high, 16 recomendado p/ hex)")
    p.add_argument("--prefix", default="usr", help="Prefixo p/ structured (default: usr)")
    p.add_argument("--include-ts", action="store_true", help="Inclui timestamp no token structured")

    p.add_argument("--count", type=int, default=50, help="Qtde de tokens/requests (default: 50)")
    p.add_argument("--rps", type=float, default=5.0, help="Requests por segundo (default: 5)")
    p.add_argument("--concurrency", type=int, default=10, help="Concorrência (default: 10)")
    p.add_argument("--timeout", type=float, default=10.0, help="Timeout em segundos (default: 10)")
    p.add_argument("--retries", type=int, default=1, help="Re-tentativas por request (default: 1)")
    p.add_argument("--out", default="", help="Arquivo CSV de saída (opcional)")
    p.add_argument("--dry-run", action="store_true", help="Não envia requests; apenas gera tokens e mede entropia")
    p.add_argument("--i-understand-authorized", action="store_true",
                   help="Confirma que você tem autorização do alvo (obrigatório para enviar requests)")
    return p.parse_args()

def main():
    args = parse_args()

    if not args.dry_run and not args.i_understand_authorized:
        print("⚠️  Execução abortada: adicione --i-understand-authorized OU rode com --dry-run.")
        sys.exit(2)

    if not args.dry_run and not args.url:
        print("⚠️  Necessário informar --url para enviar requests (ou use --dry-run).")
        sys.exit(2)

    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("\n[!] Interrompido pelo usuário.")

if __name__ == "__main__":
    main()

