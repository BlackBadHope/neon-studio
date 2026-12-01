"""web_features.py — Multi-locale Web Gemini UI helpers (Model/Reasoning picker, Deep Research/Search, Sign-in detection, /usage scraper)."""
from __future__ import annotations

import asyncio
import re
from typing import Any

from neon_studio.policy import utc_now

# --------------------------------------------------------------------------- Multi-Locale Selectors (EN / RU / UK)

MODEL_OPTIONS: dict[str, dict[str, Any]] = {
    "auto": {
        "display": "Auto",
        "labels": ["Auto", "Авто", "Автоматично", "Автоматически"],
    },
    "gemini-4-neon": {
        "display": "Gemini 4 Neon",
        "labels": ["Gemini 4 Neon", "4 Neon", "Neon"],
    },
    "gemini-4-carbon": {
        "display": "Gemini 4 Carbon",
        "labels": ["Gemini 4 Carbon", "4 Carbon", "Carbon"],
    },
    "gemini-4-hydrogen": {
        "display": "Gemini 4 Hydrogen",
        "labels": ["Gemini 4 Hydrogen", "4 Hydrogen", "Hydrogen"],
    },
}

MODEL_PICKER_BUTTON_HINTS: tuple[str, ...] = (
    "Auto",
    "Авто",
    "Gemini",
    "Neon",
    "Carbon",
    "Hydrogen",
)

REASONING_OPTIONS: dict[str, dict[str, Any]] = {
    "low": {"display": "Low", "labels": ["Low", "Низкий", "Низький"]},
    "medium": {"display": "Medium", "labels": ["Medium", "Средний", "Середній"]},
    "high": {"display": "High", "labels": ["High", "Высокий", "Високий"]},
}

VALID_WEB_TOOLS: tuple[str, ...] = (
    "none",
    "google_search",
    "deep_research",
    "canvas",
    "image",
    "video",
    "music",
)

WEB_TOOL_LABELS: dict[str, dict[str, Any]] = {
    "google_search": {
        "submenu": False,
        "display": "Google Search",
        "labels": ["Google Search", "Search", "Поиск в Google", "Пошук у Google"],
    },
    "deep_research": {
        "submenu": True,
        "display": "Deep Research",
        "labels": ["Deep Research", "Глубокое исследование", "Глибоке дослідження"],
    },
    "canvas": {
        "submenu": True,
        "display": "Canvas",
        "labels": ["Canvas"],
    },
    "image": {
        "submenu": False,
        "display": "Create image",
        "labels": ["Create image", "Create images", "Imagen", "Создать изображение", "Створити зображення"],
    },
    "video": {
        "submenu": False,
        "display": "Create video",
        "labels": ["Create video", "Veo", "Создать видео", "Створити відео"],
    },
    "music": {
        "submenu": False,
        "display": "Create music",
        "labels": ["Create music", "Создать музыку", "Створити музику"],
    },
}

SUBMENU_LABELS: tuple[str, ...] = ("More tools", "Other tools", "Другие инструменты", "Інші інструменти")
SETTINGS_LABELS: tuple[str, ...] = ("Settings", "Settings & help", "Настройки", "Налаштування", "Налаштування й довідка")
USAGE_MENU_LABELS: tuple[str, ...] = ("Usage limits", "Usage", "Лимиты использования", "Ліміти використання")

SIGNIN_LABELS: tuple[str, ...] = ("Sign in", "Log in", "Войти", "Увійти")
SIGNIN_SELECTORS: tuple[str, ...] = (
    "a:has-text('Sign in')",
    "button:has-text('Sign in')",
    "a:has-text('Войти')",
    "button:has-text('Войти')",
    "a:has-text('Увійти')",
    "button:has-text('Увійти')",
    "a[href*='accounts.google.com']",
)

PROMPT_INPUT_SELECTORS: tuple[str, ...] = (
    "div.ql-editor[contenteditable='true']",
    "rich-textarea div[contenteditable='true']",
    "div[role='textbox'][contenteditable='true']",
    "textarea[aria-label*='prompt' i]",
)

SEND_BUTTON_SELECTORS: tuple[str, ...] = (
    "button[aria-label*='Send' i]",
    "button[aria-label*='Отправить' i]",
    "button[aria-label*='Надіслати' i]",
    "button.send-button",
)

STOP_BUTTON_SELECTORS: tuple[str, ...] = (
    "button[aria-label*='Stop' i]",
    "button[aria-label*='Остановить' i]",
    "button[aria-label*='Зупинити' i]",
)


def match_model_key(label_or_key: str) -> str:
    """Normalize a user-facing or localized model label to a canonical key."""
    low = (label_or_key or "").strip().lower()
    if not low:
        return "auto"
    if low in MODEL_OPTIONS:
        return low
    for key, info in MODEL_OPTIONS.items():
        if any(lbl.lower() == low or lbl.lower() in low for lbl in info["labels"]):
            return key
    return "auto"


def match_reasoning_key(label_or_key: str) -> str:
    low = (label_or_key or "").strip().lower()
    if low in REASONING_OPTIONS:
        return low
    for key, info in REASONING_OPTIONS.items():
        if any(lbl.lower() == low for lbl in info["labels"]):
            return key
    return "medium"


def build_model_picker_selectors() -> list[str]:
    """Return resilient multi-locale CSS selectors for the Web Gemini model picker button."""
    sels: list[str] = [
        "button[data-test-id='bard-mode-menu-button']",
        "bard-mode-switcher button",
    ]
    for hint in MODEL_PICKER_BUTTON_HINTS:
        sels.append(f"button:has-text('{hint}')")
    return sels


def parse_gemini_usage_text(raw_text: str, *, page_url: str = "") -> dict[str, Any]:
    """Parse English / Russian / Ukrainian Web Gemini /usage text into structured quota metrics."""
    text = (raw_text or "").replace("\r\n", "\n")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]

    plan = ""
    if re.search(r"\bULTRA\b", text):
        plan = "ULTRA"
    elif re.search(r"\bPRO\b", text):
        plan = "PRO"

    pcts = [
        int(m.group(1))
        for m in re.finditer(
            r"(?:Used|Использовано|Використано)?\s*(\d{1,3})\s*%(?:\s*used)?",
            text,
            re.IGNORECASE,
        )
    ]
    resets = [
        m.group(0).strip()
        for m in re.finditer(
            r"(?:Resets?|Reset at|Сбросится|Буде скинуто|Оновиться)[^\n]{1,60}",
            text,
            re.IGNORECASE,
        )
    ]

    cur_pct: int | None = None
    cur_reset = ""
    week_pct: int | None = None
    week_reset = ""
    extra_usage = ""

    for i, ln in enumerate(lines):
        low = ln.lower()
        window = " ".join(lines[i : min(len(lines), i + 5)])
        block = "\n".join(lines[i : min(len(lines), i + 5)])
        if any(k in low for k in ("current usage", "5-hour", "текущее использование", "поточне використання")):
            m_p = re.search(r"(\d{1,3})\s*%", window)
            if m_p:
                cur_pct = int(m_p.group(1))
            m_r = re.search(r"(?:Resets?|Сбросится|Буде скинуто)[^\n]{1,50}", block, re.IGNORECASE)
            if m_r:
                cur_reset = m_r.group(0).strip()
        elif any(k in low for k in ("weekly limit", "weekly usage", "недельный лимит", "тижневий ліміт")):
            m_p = re.search(r"(\d{1,3})\s*%", window)
            if m_p:
                week_pct = int(m_p.group(1))
            m_r = re.search(r"(?:Resets?|Сбросится|Буде скинуто)[^\n]{1,50}", block, re.IGNORECASE)
            if m_r:
                week_reset = m_r.group(0).strip()
        elif any(k in low for k in ("extra usage", "дополнительное использование", "додаткове використання")):
            m_e = re.search(r"\b(On|Off|Вкл|Выкл|Увімкнено|Вимкнено)\b", window, re.IGNORECASE)
            if m_e:
                extra_usage = m_e.group(1)

    if cur_pct is None and len(pcts) >= 1:
        cur_pct = pcts[0]
    if week_pct is None and len(pcts) >= 2:
        week_pct = pcts[1]
    if not cur_reset and len(resets) >= 1:
        cur_reset = resets[0]
    if not week_reset and len(resets) >= 2:
        week_reset = resets[1]

    found = cur_pct is not None or week_pct is not None
    return {
        "ok": found,
        "plan": plan or "ULTRA",
        "current_pct": cur_pct,
        "current_reset": cur_reset,
        "weekly_pct": week_pct,
        "weekly_reset": week_reset,
        "extra_usage": extra_usage or "Off",
        "page_url": page_url,
        "updated_utc": utc_now(),
    }


# --------------------------------------------------------------------------- Async Playwright DOM Helpers


async def detect_signin_required(page: Any) -> bool:
    """Return True if the Gemini Web page is showing a sign-in gate (EN/RU/UK)."""
    url = (getattr(page, "url", "") or "").lower()
    if "accounts.google.com" in url:
        return True
    for sel in SIGNIN_SELECTORS:
        try:
            loc = page.locator(sel).first
            if await loc.count() > 0 and await loc.is_visible():
                return True
        except Exception:
            continue
    return False


async def select_model(page: Any, model: str) -> dict[str, Any]:
    """Open the Web Gemini model picker and choose the requested model."""
    key = match_model_key(model)
    info = MODEL_OPTIONS[key]
    picker_opened = False
    for sel in build_model_picker_selectors():
        try:
            loc = page.locator(sel).first
            if await loc.count() > 0 and await loc.is_visible():
                await loc.click(timeout=3000)
                picker_opened = True
                break
        except Exception:
            continue
    if not picker_opened:
        return {"ok": False, "model": key, "error": "Model picker button not found"}

    await asyncio.sleep(0.35)
    for label in info["labels"]:
        for sel in (
            f"[role='menuitem']:has-text('{label}')",
            f"[role='option']:has-text('{label}')",
            f"button:has-text('{label}')",
        ):
            try:
                opt = page.locator(sel).first
                if await opt.count() > 0 and await opt.is_visible():
                    await opt.click(timeout=3000)
                    return {"ok": True, "model": key, "display": info["display"]}
            except Exception:
                continue
    return {"ok": False, "model": key, "error": f"Model option {info['display']!r} not found in menu"}


async def select_reasoning(page: Any, level: str) -> dict[str, Any]:
    """Select reasoning effort level (Low / Medium / High) if exposed in the Web Gemini UI."""
    key = match_reasoning_key(level)
    info = REASONING_OPTIONS[key]
    for label in info["labels"]:
        for sel in (
            f"button:has-text('{label}')",
            f"[role='menuitem']:has-text('{label}')",
            f"[role='radio']:has-text('{label}')",
        ):
            try:
                loc = page.locator(sel).first
                if await loc.count() > 0 and await loc.is_visible():
                    await loc.click(timeout=2500)
                    return {"ok": True, "reasoning": key}
            except Exception:
                continue
    return {"ok": False, "reasoning": key, "error": "Reasoning selector not visible"}


async def toggle_web_tool(page: Any, tool_key: str) -> dict[str, Any]:
    """Toggle a native Web Gemini tool (e.g. deep_research, google_search)."""
    if tool_key == "none" or tool_key not in WEB_TOOL_LABELS:
        return {"ok": True, "tool": "none"}
    meta = WEB_TOOL_LABELS[tool_key]
    if meta.get("submenu"):
        for sub_lbl in SUBMENU_LABELS:
            try:
                loc = page.locator(f"button:has-text('{sub_lbl}')").first
                if await loc.count() > 0 and await loc.is_visible():
                    await loc.click(timeout=2500)
                    await asyncio.sleep(0.25)
                    break
            except Exception:
                continue

    for label in meta["labels"]:
        for sel in (
            f"button:has-text('{label}')",
            f"[role='menuitem']:has-text('{label}')",
            f"span:has-text('{label}')",
        ):
            try:
                loc = page.locator(sel).first
                if await loc.count() > 0 and await loc.is_visible():
                    await loc.click(timeout=2500)
                    return {"ok": True, "tool": tool_key, "display": meta["display"]}
            except Exception:
                continue
    return {"ok": False, "tool": tool_key, "error": f"Web tool {tool_key!r} not found"}


async def async_fetch_gemini_usage(ctx: Any, existing_page: Any = None) -> tuple[dict[str, Any], Any]:
    """Open or reuse a usage tab in the Playwright context and scrape /usage limits."""
    page = existing_page
    if page is not None:
        try:
            if page.is_closed():
                page = None
        except Exception:
            page = None
    if page is None:
        page = await ctx.new_page()

    last_parsed: dict[str, Any] = {"ok": False, "error": "Usage page not loaded", "updated_utc": utc_now()}
    for url in (
        "https://gemini.google.com/usage",
        "https://gemini.google.com/settings/usage",
    ):
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=25000)
            await asyncio.sleep(2.0)
            body_txt = await page.locator("body").inner_text(timeout=5000)
            parsed = parse_gemini_usage_text(body_txt, page_url=page.url)
            if parsed["ok"]:
                return parsed, page
            last_parsed = parsed
        except Exception as exc:
            last_parsed = {"ok": False, "error": str(exc), "updated_utc": utc_now()}
    return last_parsed, page
