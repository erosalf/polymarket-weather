"""
executor.py — Polymarket CLOB Order Executor
=============================================
Firma órdenes con EIP-712 y las envía al CLOB de Polymarket.
Zero dependencias externas. Usa crypto.py para keccak256 / secp256k1.

Configuración (via .env o variables de entorno):
  POLY_PRIVATE_KEY   — clave privada hex, con o sin prefijo 0x
  POLY_ADDRESS       — dirección Ethereum (se deriva automáticamente si omitida)
  POLY_CHAIN_ID      — 137 (Polygon) o 80002 (Amoy testnet) [default: 137]
  POLY_DRY_RUN       — si "1", imprime la orden pero no la envía

Contrato CTF Exchange (Polygon mainnet):
  0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E
  Verificar en https://docs.polymarket.com/#clob-api

Flujo de autenticación (L1):
  Cada request lleva las cabeceras:
    POLY_ADDRESS      — tu address
    POLY_SIGNATURE    — sig de (timestamp + "POST" + "/order" + body)
    POLY_TIMESTAMP    — unix timestamp en segundos
    POLY_NONCE        — "0"

Nota sobre tamaños USDC / shares:
  USDC en Polygon tiene 6 decimales.
  Los tokens CTF (ERC-1155) también usan 6 decimales en el CLOB.
  makerAmount = usdc_amount * 1_000_000
  takerAmount = floor(usdc_amount / price * 1_000_000)
"""

import os
import json
import time
import random
import urllib.request
import urllib.error
import datetime
from typing import Optional

from crypto import (
    keccak256, sign_hash,
    pubkey_from_privkey, pubkey_to_address,
    abi_encode_value,
)

# ── Constantes del protocolo ─────────────────────────────────────────────────

CLOB_BASE = "https://clob.polymarket.com"

# EIP-712 domain — Polymarket CTF Exchange (Polygon mainnet)
DOMAIN_NAME    = "Polymarket CTF Exchange"
DOMAIN_VERSION = "1"
CHAIN_ID_MAINNET  = 137
CHAIN_ID_TESTNET  = 80002  # Amoy
# Dirección del contrato — verificar en https://docs.polymarket.com
CTF_EXCHANGE_ADDRESS = "0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E"

USDC_DECIMALS = 6
ONE_USDC = 10 ** USDC_DECIMALS   # 1_000_000

# Signature types
SIG_TYPE_EOA = 0   # standard Ethereum wallet signature

# Sides
SIDE_BUY  = 0
SIDE_SELL = 1

# Order types
ORDER_TYPE_GTC = "GTC"  # Good-Till-Cancelled
ORDER_TYPE_FOK = "FOK"  # Fill-Or-Kill
ORDER_TYPE_GTD = "GTD"  # Good-Till-Date

# ── EIP-712 type hashes ──────────────────────────────────────────────────────

_ORDER_TYPE_STRING = (
    "Order("
    "uint256 salt,"
    "address maker,"
    "address signer,"
    "address taker,"
    "uint256 tokenId,"
    "uint256 makerAmount,"
    "uint256 takerAmount,"
    "uint256 expiration,"
    "uint256 nonce,"
    "uint256 feeRateBps,"
    "uint8 side,"
    "uint8 signatureType"
    ")"
)

_DOMAIN_TYPE_STRING = (
    "EIP712Domain("
    "string name,"
    "string version,"
    "uint256 chainId,"
    "address verifyingContract"
    ")"
)

ORDER_TYPEHASH   = keccak256(_ORDER_TYPE_STRING.encode())
DOMAIN_TYPEHASH  = keccak256(_DOMAIN_TYPE_STRING.encode())


def _domain_separator(chain_id: int, contract: str) -> bytes:
    encoded = (
        DOMAIN_TYPEHASH
        + keccak256(DOMAIN_NAME.encode())     # string → keccak256
        + keccak256(DOMAIN_VERSION.encode())  # string → keccak256
        + abi_encode_value("uint256", chain_id)
        + abi_encode_value("address", contract)
    )
    return keccak256(encoded)


# Pre-compute for mainnet
_DOMAIN_SEP_MAINNET = _domain_separator(CHAIN_ID_MAINNET, CTF_EXCHANGE_ADDRESS)
_DOMAIN_SEP_TESTNET = _domain_separator(CHAIN_ID_TESTNET, CTF_EXCHANGE_ADDRESS)


# ── Config ───────────────────────────────────────────────────────────────────

def _load_env():
    """Load .env file into os.environ if present."""
    env_path = os.path.join(os.path.dirname(__file__), ".env")
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


class Config:
    def __init__(self):
        _load_env()
        raw_key = os.environ.get("POLY_PRIVATE_KEY", "")
        if not raw_key:
            raise RuntimeError(
                "POLY_PRIVATE_KEY no configurada. "
                "Copia .env.example a .env y rellena tu clave."
            )
        raw_key = raw_key.removeprefix("0x")
        self.private_key: bytes = bytes.fromhex(raw_key)
        if len(self.private_key) != 32:
            raise ValueError("POLY_PRIVATE_KEY debe ser 32 bytes (64 hex chars)")

        # Derive address from key if not set
        pub = pubkey_from_privkey(self.private_key)
        derived = pubkey_to_address(pub)
        env_addr = os.environ.get("POLY_ADDRESS", "").strip()
        if env_addr and env_addr.lower() != derived.lower():
            raise ValueError(
                f"POLY_ADDRESS ({env_addr}) no coincide con la clave "
                f"privada ({derived})"
            )
        self.address: str = derived

        chain_str = os.environ.get("POLY_CHAIN_ID", "137")
        self.chain_id: int = int(chain_str)

        self.dry_run: bool = os.environ.get("POLY_DRY_RUN", "0") == "1"

        self.domain_sep: bytes = (
            _DOMAIN_SEP_MAINNET
            if self.chain_id == CHAIN_ID_MAINNET
            else _domain_separator(self.chain_id, CTF_EXCHANGE_ADDRESS)
        )


# ── Order building ───────────────────────────────────────────────────────────

def build_order(
    cfg: Config,
    token_id: str,
    price: float,
    usdc_amount: float,
    side: int = SIDE_BUY,
    expiration: int = 0,     # 0 = no expiry (GTC)
    nonce: int = 0,
    fee_rate_bps: int = 0,
) -> dict:
    """
    Build an unsigned order dict.

    token_id    : CLOB token ID string (from scanner)
    price       : decimal price, e.g. 0.45
    usdc_amount : USDC to spend (maker side) for a BUY
    """
    maker_amount = int(usdc_amount * ONE_USDC)
    taker_amount = int(maker_amount / price) if price > 0 else 0

    return {
        "salt":          random.randint(1, 2**256 - 1),
        "maker":         cfg.address,
        "signer":        cfg.address,
        "taker":         "0x0000000000000000000000000000000000000000",
        "tokenId":       int(token_id),
        "makerAmount":   maker_amount,
        "takerAmount":   taker_amount,
        "expiration":    expiration,
        "nonce":         nonce,
        "feeRateBps":    fee_rate_bps,
        "side":          side,
        "signatureType": SIG_TYPE_EOA,
    }


def _hash_order(order: dict) -> bytes:
    """Compute the EIP-712 struct hash for an Order."""
    encoded = (
        ORDER_TYPEHASH
        + abi_encode_value("uint256", order["salt"])
        + abi_encode_value("address", order["maker"])
        + abi_encode_value("address", order["signer"])
        + abi_encode_value("address", order["taker"])
        + abi_encode_value("uint256", order["tokenId"])
        + abi_encode_value("uint256", order["makerAmount"])
        + abi_encode_value("uint256", order["takerAmount"])
        + abi_encode_value("uint256", order["expiration"])
        + abi_encode_value("uint256", order["nonce"])
        + abi_encode_value("uint256", order["feeRateBps"])
        + abi_encode_value("uint8",   order["side"])
        + abi_encode_value("uint8",   order["signatureType"])
    )
    return keccak256(encoded)


def sign_order(cfg: Config, order: dict) -> str:
    """
    EIP-712 sign an order. Returns hex signature string (0x-prefixed, 65 bytes).
    """
    struct_hash = _hash_order(order)
    # EIP-712 final message: \x19\x01 + domainSeparator + structHash
    msg_hash = keccak256(b'\x19\x01' + cfg.domain_sep + struct_hash)
    sig = sign_hash(cfg.private_key, msg_hash)
    # Ethereum legacy v: add 27
    r, s, v = sig[:32], sig[32:64], sig[64]
    v_eth = v + 27
    return "0x" + (r + s + bytes([v_eth])).hex()


# ── L1 authentication ────────────────────────────────────────────────────────

def _l1_auth_headers(cfg: Config, method: str, path: str, body: str) -> dict:
    """
    Generate POLY_* authentication headers for L1 auth.
    Polymarket signs: keccak256(timestamp + method + path + body)
    """
    ts = str(int(time.time()))
    message = ts + method.upper() + path + body
    msg_hash = keccak256(message.encode())
    sig = sign_hash(cfg.private_key, msg_hash)
    r, s, v = sig[:32], sig[32:64], sig[64]
    sig_hex = "0x" + (r + s + bytes([v + 27])).hex()
    return {
        "POLY_ADDRESS":   cfg.address,
        "POLY_SIGNATURE": sig_hex,
        "POLY_TIMESTAMP": ts,
        "POLY_NONCE":     "0",
    }


# ── HTTP helper ───────────────────────────────────────────────────────────────

def _post_json(url: str, payload: dict, headers: dict = None) -> dict:
    body = json.dumps(payload).encode()
    h = {
        "Content-Type":  "application/json",
        "User-Agent":    "polymarket-weather-bot/0.1",
        "Accept":        "application/json",
    }
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        err_body = e.read().decode(errors="replace")
        raise RuntimeError(f"HTTP {e.code} from {url}: {err_body}") from e


# ── Main entry point ──────────────────────────────────────────────────────────

def place_order(
    signal: dict,
    cfg: Config | None = None,
    order_type: str = ORDER_TYPE_GTC,
) -> dict:
    """
    Build, sign and submit an order to the Polymarket CLOB.

    signal   : dict from scanner.find_signals() / scan()
    cfg      : Config instance (loaded from .env if None)
    Returns  : CLOB API response dict

    Raises RuntimeError on HTTP error or config problems.
    """
    if cfg is None:
        cfg = Config()

    token_id = signal.get("token_id")
    if not token_id:
        raise ValueError(
            f"token_id vacío para {signal['city']} {signal['bucket']}°C — "
            "no se puede enviar la orden. Verifica que la Gamma API devuelve "
            "clobTokenIds para este mercado."
        )

    price       = signal["price"]
    stake_usdc  = signal["stake_usdc"]

    # ── Build ──
    order = build_order(
        cfg=cfg,
        token_id=token_id,
        price=price,
        usdc_amount=stake_usdc,
        side=SIDE_BUY,
    )

    # ── Sign ──
    signature = sign_order(cfg, order)

    # ── Prepare API payload ──
    api_order = {
        "salt":          str(order["salt"]),
        "maker":         order["maker"],
        "signer":        order["signer"],
        "taker":         order["taker"],
        "tokenId":       str(order["tokenId"]),
        "makerAmount":   str(order["makerAmount"]),
        "takerAmount":   str(order["takerAmount"]),
        "expiration":    str(order["expiration"]),
        "nonce":         str(order["nonce"]),
        "feeRateBps":    str(order["feeRateBps"]),
        "side":          "BUY" if order["side"] == SIDE_BUY else "SELL",
        "signatureType": order["signatureType"],
        "signature":     signature,
    }
    payload = {
        "order":     api_order,
        "owner":     cfg.address,
        "orderType": order_type,
    }

    # ── Dry run ──
    if cfg.dry_run:
        print(f"\n[DRY RUN] Orden que se enviaría:")
        print(json.dumps(payload, indent=2))
        return {"dry_run": True, "payload": payload}

    # ── Auth headers ──
    path    = "/order"
    body_str = json.dumps(payload)
    auth_headers = _l1_auth_headers(cfg, "POST", path, body_str)

    # ── Submit ──
    url = CLOB_BASE + path
    response = _post_json(url, payload, headers=auth_headers)

    print(f"  ✓ Orden enviada — {signal['city']} {signal['bucket']}°C  "
          f"${stake_usdc:.2f} USDC  token={token_id[:10]}…")
    print(f"    Respuesta: {response}")
    return response


def place_all_signals(
    signals: list[dict],
    cfg: Config | None = None,
    max_orders: int = 10,
) -> list[dict]:
    """
    Envía órdenes para todas las señales de la lista.
    Respeta max_orders para no exceder el rate limit del CLOB.
    """
    if cfg is None:
        cfg = Config()

    results = []
    for i, sig in enumerate(signals[:max_orders]):
        try:
            r = place_order(sig, cfg=cfg)
            results.append({"signal": sig, "result": r, "ok": True})
        except Exception as e:
            print(f"  ✗ Error en {sig['city']} {sig['bucket']}°C: {e}")
            results.append({"signal": sig, "error": str(e), "ok": False})
        if i < len(signals) - 1:
            time.sleep(0.3)  # 300ms entre órdenes — respetar rate limit

    return results


# ── CLI rápido ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    print("executor.py — prueba de configuración")
    try:
        cfg = Config()
        print(f"  Address  : {cfg.address}")
        print(f"  Chain ID : {cfg.chain_id}")
        print(f"  Dry run  : {cfg.dry_run}")

        # Verificar firma (sin enviar nada)
        dummy_order = build_order(
            cfg=cfg,
            token_id="999999999",
            price=0.5,
            usdc_amount=1.0,
        )
        sig = sign_order(cfg, dummy_order)
        print(f"  Firma EIP-712 OK: {sig[:20]}…")
        print("\n✓ Executor configurado correctamente.")
    except RuntimeError as e:
        print(f"\n✗ {e}", file=sys.stderr)
        sys.exit(1)
