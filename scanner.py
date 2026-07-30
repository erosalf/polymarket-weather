"""
Polymarket Weather Bot — Scanner
=================================
Detecta ventanas de entrada en mercados de temperatura europeos.
Pipeline:
1. Fetch pronóstico Open-Meteo (nowcast del día)
2. Aplicar corrección de bias calibrada por ciudad
3. Calcular distribución de probabilidad por bucket
4. Fetch Gamma API → buckets activos + precios
5. Comparar prob_bot vs precio_mercado
6. Emitir señal si delta > umbral

Fuentes de resolución (Wunderground):
  Londres     → EGLC  (London City Airport)
  París       → LFPB  (Paris Le Bourget)
  Madrid      → LEMD  (Adolfo Suárez Barajas)
  Ámsterdam   → EHAM  (Amsterdam Schiphol)       ← PENDIENTE calibración
  Múnich      → EDDM  (Munich Franz Josef Strauss) ← PENDIENTE calibración
  Milán       → LIML  (Milan Linate)              ← PENDIENTE calibración
"""
import urllib.request
import json
import datetime
import math
import time

# ── Configuración de ciudades ────────────────────────────────────────────────
CITIES = {
    "Londres": {
        "slug":   "london",
        "lat":    51.5048,
        "lon":    -0.0495,
        "metar":  "EGLC",
        # Corrección bias: OM-ERA5 sobreestima en +0.47°C → restar
        "bias":   -0.47,
        # Desviación estándar calibrada (σ del error residual)
        "sigma":  0.78,
    },
    "París": {
        "slug":   "paris",
        "lat":    48.9696,
        "lon":     2.4411,
        "metar":  "LFPB",
        # OM-ERA5 subestima en -0.78°C → sumar
        "bias":   +0.78,
        "sigma":  0.92,
    },
    "Madrid": {
        "slug":   "madrid",
        "lat":    40.4719,
        "lon":    -3.5626,
        "metar":  "LEMD",
        # OM-ERA5 subestima en -0.28°C → sumar
        "bias":   +0.28,
        "sigma":  0.59,
    },
    # ── Nuevas ciudades (bias/sigma = defaults conservadores hasta calibrar) ──
    "Ámsterdam": {
        "slug":   "amsterdam",
        "lat":    52.3105,
        "lon":     4.7683,
        "metar":  "EHAM",
        # TODO: calibrar contra historial EHAM de Wunderground
        "bias":   0.0,
        "sigma":  1.5,
        "needs_calibration": True,
    },
    "Múnich": {
        "slug":   "munich",
        "lat":    48.3538,
        "lon":    11.7861,
        "metar":  "EDDM",
        # TODO: calibrar contra historial EDDM de Wunderground
        "bias":   0.0,
        "sigma":  1.5,
        "needs_calibration": True,
    },
    "Milán": {
        "slug":   "milan",
        "lat":    45.4453,
        "lon":     9.2767,
        "metar":  "LIML",
        # TODO: calibrar contra historial LIML de Wunderground
        "bias":   0.0,
        "sigma":  1.5,
        "needs_calibration": True,
    },
}

# ── Parámetros del bot ───────────────────────────────────────────────────────
# Delta mínimo (prob_bot - precio_mercado) para emitir señal
MIN_EDGE = 0.15          # 15 puntos porcentuales

# Precio máximo de entrada (no entrar si el mercado ya lo ha descontado)
MAX_ENTRY_PRICE = 0.80   # 80¢ — por encima de esto, poco upside

# Precio mínimo de entrada (evitar buckets con liquidez residual de 0.001)
MIN_ENTRY_PRICE = 0.003  # 0.3¢

# Apuesta máxima por señal en USDC (sin Kelly aún, flat sizing inicial)
MAX_STAKE_USDC = 50.0

# Mínimo de liquidez disponible en el bucket para entrar
MIN_LIQUIDITY = 500.0    # $500 USDC

# ── Helpers HTTP ─────────────────────────────────────────────────────────────
def _fetch_json(url: str, timeout: int = 15) -> dict | list:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "polymarket-weather-bot/0.1"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)

# ── Paso 1: Pronóstico Open-Meteo ───────────────────────────────────────────
def fetch_forecast(lat: float, lon: float) -> float | None:
    """
    Devuelve la Tmax pronosticada para hoy en °C.
    Open-Meteo usa el modelo ECMWF IFS + GFS blend (best_match).
    A partir de mediodía el 'pronóstico' ya incorpora observaciones parciales
    del día → se convierte en un nowcast muy preciso.
    """
    url = (
        f"https://api.open-meteo.com/v1/forecast"
        f"?latitude={lat}&longitude={lon}"
        f"&daily=temperature_2m_max"
        f"&timezone=UTC"
        f"&forecast_days=1"
    )
    try:
        data = _fetch_json(url)
        return data["daily"]["temperature_2m_max"][0]
    except Exception as e:
        print(f"  [forecast] Error: {e}")
        return None

# ── Paso 2: Temperatura corregida y distribución ─────────────────────────────
def corrected_temp(t_raw: float, bias: float) -> float:
    """Aplica corrección de bias calibrada."""
    return t_raw + bias


def bucket_probabilities(t_corrected: float, sigma: float,
                          buckets: list[int]) -> dict[int, float]:
    """
    Asigna probabilidad a cada bucket usando distribución normal
    centrada en t_corrected con σ calibrado.
    P(bucket=k) = Φ((k+0.5 - μ)/σ) - Φ((k-0.5 - μ)/σ)
    donde Φ es la CDF de la normal estándar.
    """
    def norm_cdf(x: float) -> float:
        """CDF normal estándar — aproximación de Abramowitz & Stegun."""
        t = 1.0 / (1.0 + 0.2316419 * abs(x))
        poly = t * (0.319381530
                    + t * (-0.356563782
                    + t * (1.781477937
                    + t * (-1.821255978
                    + t * 1.330274429))))
        cdf = 1.0 - (1.0 / math.sqrt(2 * math.pi)) * math.exp(-0.5 * x**2) * poly
        return cdf if x >= 0 else 1.0 - cdf

    probs = {}
    for k in buckets:
        lo = (k - 0.5 - t_corrected) / sigma
        hi = (k + 0.5 - t_corrected) / sigma
        probs[k] = max(0.0, norm_cdf(hi) - norm_cdf(lo))

    # Normalizar (la cola fuera del rango de buckets se descarta)
    total = sum(probs.values())
    if total > 0:
        probs = {k: v / total for k, v in probs.items()}
    return probs

# ── Paso 3: Fetch mercados Gamma API ─────────────────────────────────────────
def fetch_market_buckets(city_slug: str, date: datetime.date) -> list[dict]:
    """
    Devuelve los buckets de temperatura para una ciudad y fecha.
    Cada bucket tiene: temp (int °C), price (float), liquidity (float), token_id (str)

    FIX: clobTokenIds puede venir como JSON string '["123","456"]' en vez de lista.
    """
    month = date.strftime("%B").lower()
    day   = date.day
    year  = date.year
    slug  = f"highest-temperature-in-{city_slug}-on-{month}-{day}-{year}"
    url = f"https://gamma-api.polymarket.com/events?slug={slug}&limit=1"

    try:
        events = _fetch_json(url)
    except Exception as e:
        print(f"  [gamma] Error fetching {slug}: {e}")
        return []

    if not events:
        return []

    markets = events[0].get("markets", [])
    buckets = []

    for m in markets:
        title = m.get("groupItemTitle", "")

        # Parsear temperatura del título ("28°C", "33 or below°C", "40 or higher°C")
        temp_str = title.replace("°C", "").strip()
        is_catchall = "or below" in temp_str or "or above" in temp_str or "or higher" in temp_str
        try:
            temp_val = int(temp_str.split()[0])
        except (ValueError, IndexError):
            continue

        price     = _parse_price(m)
        liquidity = float(m.get("liquidityNum") or m.get("liquidity") or 0)

        # ── BUG FIX: clobTokenIds puede ser string JSON en vez de lista ──────
        raw_ids = m.get("clobTokenIds") or []
        if isinstance(raw_ids, str):
            try:
                raw_ids = json.loads(raw_ids)
            except (json.JSONDecodeError, ValueError):
                raw_ids = []
        token_id  = raw_ids[0] if raw_ids else None
        # ─────────────────────────────────────────────────────────────────────

        condition = m.get("conditionId", "")

        buckets.append({
            "temp":        temp_val,
            "label":       title,
            "price":       price,
            "liquidity":   liquidity,
            "is_catchall": is_catchall,
            "token_id":    token_id,
            "condition_id": condition,
        })

    return sorted(buckets, key=lambda x: x["temp"])


def _parse_price(market: dict) -> float | None:
    """Extrae el mejor precio de compra disponible."""
    for field in ["bestAsk", "lastTradePrice", "outcomePrices"]:
        v = market.get(field)
        if v is None:
            continue
        if isinstance(v, list):
            # outcomePrices puede ser [yes_price, no_price]
            try:
                return float(v[0])
            except (ValueError, IndexError):
                continue
        try:
            f = float(v)
            if 0.0 < f <= 1.0:
                return f
        except (ValueError, TypeError):
            continue
    return None

# ── Paso 4: Detectar señales ─────────────────────────────────────────────────
def find_signals(city_name: str, cfg: dict,
                 date: datetime.date) -> list[dict]:
    """
    Ejecuta el pipeline completo para una ciudad y fecha.
    Devuelve lista de señales (puede ser vacía).
    """
    signals = []

    if cfg.get("needs_calibration"):
        print(f"  ⚠  bias/σ sin calibrar — señales con mayor incertidumbre")

    # 1. Pronóstico
    t_raw = fetch_forecast(cfg["lat"], cfg["lon"])
    if t_raw is None:
        print(f"  [{city_name}] Sin pronóstico disponible")
        return []

    # 2. Temperatura corregida y distribución
    t_corr  = corrected_temp(t_raw, cfg["bias"])
    sigma   = cfg["sigma"]

    # 3. Buckets del mercado
    buckets = fetch_market_buckets(cfg["slug"], date)
    if not buckets:
        print(f"  [{city_name}] Sin mercado activo para {date}")
        return []

    # Extraer lista de temperaturas enteras (excluyendo catchall)
    bucket_temps = [b["temp"] for b in buckets if not b["is_catchall"]]
    probs = bucket_probabilities(t_corr, sigma, bucket_temps)

    # 4. Comparar prob_bot vs precio_mercado
    for b in buckets:
        if b["is_catchall"]:
            continue
        price = b["price"]
        if price is None:
            continue
        if price < MIN_ENTRY_PRICE or price > MAX_ENTRY_PRICE:
            continue
        if b["liquidity"] < MIN_LIQUIDITY:
            continue

        prob_bot = probs.get(b["temp"], 0.0)
        edge     = prob_bot - price

        if edge >= MIN_EDGE:
            # Kelly fraccionario (f/4 para ser conservadores)
            kelly_full = edge / (1 - price) if price < 1 else 0
            kelly_frac = kelly_full / 4
            stake = min(MAX_STAKE_USDC, MAX_STAKE_USDC * kelly_frac * 4)

            signals.append({
                "city":        city_name,
                "metar":       cfg["metar"],
                "date":        date,
                "bucket":      b["temp"],
                "label":       b["label"],
                "price":       price,
                "prob_bot":    prob_bot,
                "edge":        edge,
                "t_raw":       t_raw,
                "t_corrected": t_corr,
                "liquidity":   b["liquidity"],
                "kelly_full":  kelly_full,
                "kelly_frac":  kelly_frac,
                "stake_usdc":  stake,
                "roi_if_win":  (1.0 / price - 1) * 100 if price > 0 else 0,
                "token_id":    b["token_id"],
                "condition_id": b["condition_id"],
                "calibrated":  not cfg.get("needs_calibration", False),
            })

    return signals

# ── Entrypoint: escanear todas las ciudades ──────────────────────────────────
def scan(date: datetime.date | None = None,
         verbose: bool = True) -> list[dict]:
    """
    Escanea todas las ciudades configuradas para la fecha dada.
    Por defecto usa hoy.
    Devuelve lista de señales ordenadas por edge descendente.
    """
    if date is None:
        date = datetime.date.today()

    if verbose:
        print(f"\n{'='*65}")
        print(f"  POLYMARKET WEATHER SCANNER — {date}  "
              f"{datetime.datetime.utcnow().strftime('%H:%M UTC')}")
        print(f"{'='*65}\n")

    all_signals = []
    for city_name, cfg in CITIES.items():
        if verbose:
            calibrated = "" if not cfg.get("needs_calibration") else " [⚠ sin calibrar]"
            print(f"── {city_name} ({cfg['metar']}){calibrated} ──")
        signals = find_signals(city_name, cfg, date)
        all_signals.extend(signals)
        if verbose:
            if not signals:
                print("  Sin señales\n")
            else:
                for s in signals:
                    print(f"  ✦ SEÑAL  bucket={s['bucket']}°C  "
                          f"precio={s['price']:.3f}  "
                          f"prob_bot={s['prob_bot']:.2%}  "
                          f"edge={s['edge']:+.2%}")
                    print(f"    Tmax pronosticada: {s['t_raw']:.1f}°C → "
                          f"corregida: {s['t_corrected']:.1f}°C")
                    print(f"    Liquidez: ${s['liquidity']:,.0f}  |  "
                          f"Kelly: {s['kelly_frac']:.1%}  |  "
                          f"Stake sugerido: ${s['stake_usdc']:.2f}")
                    print(f"    ROI si gana: {s['roi_if_win']:.0f}%")
                    print()
        time.sleep(0.5)

    # Ordenar por edge descendente
    all_signals.sort(key=lambda x: -x["edge"])

    if verbose:
        print(f"{'='*65}")
        print(f"  Total señales: {len(all_signals)}")
        if all_signals:
            print(f"  Mejor señal: {all_signals[0]['city']} "
                  f"{all_signals[0]['bucket']}°C "
                  f"edge={all_signals[0]['edge']:+.2%}")
        print(f"{'='*65}\n")

    return all_signals

# ── Ejecución directa ────────────────────────────────────────────────────────
if __name__ == "__main__":
    signals = scan()
    if signals:
        print("\nRESUMEN DE SEÑALES:")
        print(f"{'Ciudad':<12} {'METAR':<6} {'Bucket':>7} "
              f"{'Precio':>8} {'ProbBot':>9} {'Edge':>8} "
              f"{'Stake$':>8} {'ROI%':>7}")
        print("-" * 68)
        for s in signals:
            cal = "" if s["calibrated"] else " ⚠"
            print(f"{s['city']:<12} {s['metar']:<6} {s['bucket']:>6}°C "
                  f"{s['price']:>8.3f} "
                  f"{s['prob_bot']:>8.2%} "
                  f"{s['edge']:>+7.2%} "
                  f"{s['stake_usdc']:>7.2f} "
                  f"{s['roi_if_win']:>6.0f}%{cal}")
