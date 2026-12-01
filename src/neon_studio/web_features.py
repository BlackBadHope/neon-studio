"""web_features.py — Multi-locale Web Gemini UI helpers (Model/Reasoning picker, Deep Research/Search, Sign-in detection, /usage scraper)."""
from __future__ import annotations

import asyncio
from pathlib import Path
import re
from typing import Any, Callable
from urllib.parse import urlparse

from neon_studio.policy import utc_now

TRUSTED_GOOGLE_MEDIA_HOSTS: tuple[str, ...] = ("gemini.google.com",)
TRUSTED_GOOGLE_MEDIA_SUFFIXES: tuple[str, ...] = (".googleusercontent.com", ".gstatic.com")


def is_trusted_google_media_url(url: str) -> bool:
    """Allow authenticated media fetches strictly from trusted Google hosts over HTTPS."""
    raw = (url or "").strip()
    if not raw:
        return False
    try:
        parsed = urlparse(raw)
    except Exception:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username or parsed.password:
        return False
    if parsed.port not in (None, 443):
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in TRUSTED_GOOGLE_MEDIA_HOSTS:
        return True
    return any(host.endswith(suf) and len(host) > len(suf) for suf in TRUSTED_GOOGLE_MEDIA_SUFFIXES)


def assert_trusted_google_media_url(url: str) -> str:
    """Fail closed if a media fetch URL does not point to a trusted Google HTTPS host."""
    if not is_trusted_google_media_url(url):
        raise ValueError(f"Blocked untrusted authenticated media host: {(url or '')[:120]!r}")
    return url.strip()

# --------------------------------------------------------------------------- Multi-Locale Selectors (EN / RU / UK)

MODEL_OPTIONS: dict[str, dict[str, Any]] = {
    "auto": {
        "display": "Auto",
        "labels": ["Auto", "Авто", "Автоматично", "Автоматически", "Підлаштовується"],
    },
    "gemini-4-neon": {
        "display": "Gemini 4 Neon",
        "labels": ["Gemini 4 Neon", "4 Neon", "Deep analysis", "Поглиблений аналіз", "Neon"],
    },
    "gemini-4-carbon": {
        "display": "Gemini 4 Carbon",
        "labels": ["Gemini 4 Carbon", "4 Carbon", "Code and complex", "Код і складні задачі", "Carbon"],
    },
    "gemini-4-hydrogen": {
        "display": "Gemini 4 Hydrogen",
        "labels": ["Gemini 4 Hydrogen", "4 Hydrogen", "Everyday", "Допомога зі щоденними", "Hydrogen"],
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
    "low": {
        "display": "Low",
        "labels": ["Less thinking", "Low", "Менше міркування", "Швидко й ефективно", "Меньше рассуждений", "Низкий", "Низький"],
    },
    "medium": {
        "display": "Medium",
        "labels": ["Moderate thinking", "Medium", "Помірне міркування", "Збалансовано", "Умеренное рассуждение", "Средний", "Середній"],
    },
    "high": {
        "display": "High",
        "labels": ["More thinking", "High", "Більше міркування", "Дуже ретельно", "Больше рассуждений", "Высокий", "Високий"],
    },
}

REASONING_MENU_HEADERS: tuple[str, ...] = (
    "Reasoning level",
    "Thinking level",
    "Рівень міркування",
    "Уровень рассуждения",
)

DEEP_RESEARCH_CONFIRM_LABELS: tuple[str, ...] = (
    "Start research",
    "Почати дослідження",
    "Розпочати дослідження",
    "Начать исследование",
    "Розпочати",
)

DEEP_RESEARCH_PROGRESS_MARKERS: tuple[str, ...] = (
    "researching websites",
    "searching websites",
    "analyzing results",
    "дослідження триває",
    "переглядаю сайти",
    "аналізую результати",
    "исследование продолжается",
    "просматриваю сайты",
)

CAPTCHA_IFRAME_SELECTOR = "iframe[src*='recaptcha'], iframe[src*='captcha'], iframe[title*='challenge' i]"
RESPONSE_SELECTOR = "model-response"
RESPONSE_BODY_SELECTOR = "model-response-content"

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
UPLOAD_MENU_LABELS: tuple[str, ...] = (
    "Upload files",
    "Upload image",
    "Upload",
    "Загрузить файлы",
    "Завантажити файли",
    "Завантажити зображення",
)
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
        sels.append(f"button[aria-haspopup='menu']:has-text('{hint}')")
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


def reconstruct_fenced_blocks(txt: str, code_blocks: list[dict[str, Any]]) -> str:
    """Re-append fenced protocol/JSON blocks stripped by Web Gemini's <code-block> innerText rendering."""
    if not code_blocks:
        return txt
    reconstructed: list[str] = []
    for blk in code_blocks:
        lang = str(blk.get("lang") or "").strip().lower()
        code = str(blk.get("code") or "").strip()
        if not code:
            continue
        if lang in ("gemini-tool-call", "gemini-final", "gemini-tool-result"):
            if code not in txt:
                reconstructed.append(f"````{lang}\n{code}\n````")
        elif code.startswith(("{", "[")) and code not in txt:
            reconstructed.append(f"````json\n{code}\n````")
    if not reconstructed:
        return txt
    return txt + "\n\n" + "\n\n".join(reconstructed)


DOM_CLEAN_RESPONSE_JS = r"""(el) => {
    const candidates = Array.from(el.querySelectorAll('message-content .markdown, model-response-content .markdown, message-content, model-response-content, .markdown'));
    const root = candidates.find((c) => !c.closest('model-thoughts, [data-test-id*="thought"], .thoughts-container, .thought-panel')) || el;
    const clone = root.cloneNode(true);
    const junkSel = [
        'model-thoughts',
        '[data-test-id*="thought"]',
        '.thoughts-container',
        '.thought-panel',
        '.cdk-visually-hidden',
        '.sr-only',
        '[aria-hidden="true"]',
        'message-actions',
        'response-container-footer',
        '.response-footer',
        'mat-icon',
        'button'
    ].join(', ');
    for (const n of Array.from(clone.querySelectorAll(junkSel))) {
        n.remove();
    }
    const genericLangRe = /^(?:фрагмент коду|фрагмент кода|code snippet|код|code|copy|копіювати|копировать)$/i;
    const fences = [];
    const putFence = (lang, rawCode) => {
        let l = (lang || '').trim();
        if (genericLangRe.test(l)) l = '';
        l = l.toLowerCase().replace(/[^a-z0-9_+-]/g, '');
        const code = (rawCode || '').replace(/\r\n/g, '\n').replace(/\n+$/, '');
        if (!l && (code.trim().startsWith('{') || code.trim().startsWith('['))) {
            l = 'json';
        }
        const f = code.includes('```') ? '````' : '```';
        const idx = fences.length;
        fences.push(f + l + '\n' + code + '\n' + f);
        return '\n\n@@NEONFENCE_' + idx + '@@\n\n';
    };

    const childrenMd = (parent) => {
        let s = '';
        for (const ch of Array.from(parent.childNodes)) {
            s += toMd(ch);
        }
        return s;
    };

    const toMd = (node) => {
        if (!node) return '';
        if (node.nodeType === 3) {
            return node.nodeValue || '';
        }
        if (node.nodeType !== 1) return '';
        const tag = (node.tagName || '').toLowerCase();
        if (tag === 'code-block') {
            const langEl = node.querySelector('.code-block-decoration span, [class*="language"]');
            const codeEl = node.querySelector('pre code, code, pre');
            const lang = langEl ? (langEl.textContent || '') : '';
            const code = codeEl ? (codeEl.textContent || '') : '';
            return putFence(lang, code);
        }
        if (tag === 'pre') {
            const codeEl = node.querySelector('code') || node;
            const cls = ((codeEl.className || '') + ' ' + (node.className || ''));
            const m = cls.match(/language-([A-Za-z0-9_+-]+)/);
            return putFence(m ? m[1] : '', codeEl.textContent || '');
        }
        if (tag === 'br') return '\n';
        if (tag === 'hr') return '\n\n---\n\n';
        if (tag === 'code') {
            const t = (node.textContent || '').replace(/\r?\n/g, ' ').trim();
            return t ? ('`' + t + '`') : '';
        }
        if (tag === 'strong' || tag === 'b') {
            const inner = childrenMd(node).trim();
            return inner ? ('**' + inner + '**') : '';
        }
        if (/^h[1-6]$/.test(tag)) {
            const lvl = Math.min(4, parseInt(tag.slice(1), 10) || 2);
            const inner = childrenMd(node).replace(/\s*\n+\s*/g, ' ').trim();
            return inner ? ('\n\n' + '#'.repeat(lvl) + ' ' + inner + '\n\n') : '';
        }
        if (tag === 'table') {
            const trs = Array.from(node.querySelectorAll('tr'));
            if (!trs.length) return childrenMd(node);
            const matrix = [];
            let maxCols = 0;
            for (const tr of trs) {
                const cells = Array.from(tr.children).filter((c) => {
                    const ct = (c.tagName || '').toLowerCase();
                    return ct === 'th' || ct === 'td';
                });
                if (!cells.length) continue;
                const row = cells.map((c) => childrenMd(c).replace(/\s*\n+\s*/g, ' ').replace(/\|/g, '\\|').trim());
                if (row.length > maxCols) maxCols = row.length;
                matrix.push(row);
            }
            if (!matrix.length || maxCols === 0) return childrenMd(node);
            const padRow = (r) => {
                const out = [];
                for (let k = 0; k < maxCols; k++) out.push(r[k] != null ? r[k] : '');
                return '| ' + out.join(' | ') + ' |';
            };
            const lines = [padRow(matrix[0]), '| ' + Array(maxCols).fill('---').join(' | ') + ' |'];
            for (let r = 1; r < matrix.length; r++) lines.push(padRow(matrix[r]));
            return '\n\n' + lines.join('\n') + '\n\n';
        }
        if (tag === 'ul' || tag === 'ol') {
            const items = [];
            let num = 1;
            for (const ch of Array.from(node.children)) {
                if ((ch.tagName || '').toLowerCase() !== 'li') continue;
                const body = childrenMd(ch).trim().replace(/\n{2,}/g, '\n  ');
                if (body) {
                    items.push((tag === 'ol' ? (num++ + '. ') : '- ') + body);
                }
            }
            return items.length ? ('\n\n' + items.join('\n') + '\n\n') : childrenMd(node);
        }
        if (tag === 'li') {
            const body = childrenMd(node).trim();
            return body ? ('\n- ' + body + '\n') : '';
        }
        if (tag === 'blockquote') {
            const body = childrenMd(node).trim();
            if (!body) return '';
            return '\n\n' + body.split('\n').map((l) => '> ' + l).join('\n') + '\n\n';
        }
        if (tag === 'p') {
            const inner = childrenMd(node).trim();
            return inner ? ('\n\n' + inner + '\n\n') : '';
        }
        if (tag === 'div' || tag === 'section' || tag === 'article' || tag === 'header' || tag === 'footer') {
            const inner = childrenMd(node);
            return inner.trim() ? ('\n' + inner + '\n') : '';
        }
        return childrenMd(node);
    };

    let txt = toMd(clone).replace(/\r\n/g, '\n');
    txt = txt.replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
    txt = txt.replace(/@@NEONFENCE_(\d+)@@/g, (_, idx) => fences[Number(idx)] || '');
    txt = txt.replace(/^(?:Повідомлення Gemini|Сообщение Gemini|Gemini said)\s*[:\n\s]*/i, '');
    return txt.trim();
}"""


async def async_attach_files(
    page: Any,
    attachments: list[str] | None,
    *,
    status_cb: Callable[[str], None] | None = None,
) -> list[str]:
    """Attach local uploaded files/screenshots into the Gemini Web composer."""
    if not attachments:
        return []
    valid_paths = [str(Path(p).resolve()) for p in attachments if Path(p).is_file()]
    if not valid_paths:
        return []
    uploaded: list[str] = []
    try:
        file_input = page.locator("input[type='file']").first
        if await file_input.count() > 0:
            await file_input.set_input_files(valid_paths)
            uploaded = [Path(p).name for p in valid_paths]
            await asyncio.sleep(1.2)
        elif await _open_composer_plus_menu(page):
            async with page.expect_file_chooser(timeout=5000) as fc_info:
                picked = await _click_visible_by_labels(page, UPLOAD_MENU_LABELS)
                if not picked:
                    raise RuntimeError("Upload menu item not found")
            chooser = await fc_info.value
            await chooser.set_files(valid_paths)
            uploaded = [Path(p).name for p in valid_paths]
            await asyncio.sleep(1.4)
        if uploaded and status_cb:
            status_cb("Attached files: " + ", ".join(uploaded))
    except Exception as exc:
        try:
            await page.keyboard.press("Escape")
        except Exception:
            pass
        if status_cb:
            status_cb(f"Could not attach file in Web Gemini: {exc}")
    return uploaded


async def _click_visible_by_labels(page: Any, labels: list[str] | tuple[str, ...]) -> str | None:
    for lbl in labels:
        loc = page.locator(
            f"[role='menuitem']:has-text('{lbl}'), "
            f"[role='menuitemcheckbox']:has-text('{lbl}'), "
            f"[role='menuitemradio']:has-text('{lbl}'), "
            f"[role='option']:has-text('{lbl}'), "
            f"button:has-text('{lbl}')"
        )
        try:
            cnt = await loc.count()
        except Exception:
            continue
        for idx in range(min(cnt, 6)):
            el = loc.nth(idx)
            try:
                if await el.is_visible():
                    await el.click(timeout=2500)
                    await asyncio.sleep(0.32)
                    return lbl
            except Exception:
                continue
    return None


async def _open_composer_plus_menu(page: Any) -> bool:
    selectors = (
        "button[aria-label*='Tools' i]",
        "button[aria-label*='Upload' i]",
        "button[aria-label*='Add files' i]",
        "button[aria-label*='Add' i]",
        "button[aria-label*='Інструмент' i]",
        "button[aria-label*='Відкрити меню завантаження' i]",
        "button[aria-label*='Додати' i]",
        "button[aria-label*='Добавить' i]",
        "uploader button.upload-card-button",
        "button.upload-card-button",
        ".input-area-container button[aria-haspopup='menu']",
        "rich-textarea ~ * button[aria-haspopup='menu']",
    )
    for sel in selectors:
        loc = page.locator(sel)
        try:
            cnt = await loc.count()
        except Exception:
            continue
        for i in range(min(cnt, 4)):
            el = loc.nth(i)
            try:
                if await el.is_visible():
                    await el.click(timeout=2500)
                    await asyncio.sleep(0.4)
                    return True
            except Exception:
                continue
    return False


async def _find_visible_model_picker(page: Any) -> Any | None:
    for sel in build_model_picker_selectors():
        try:
            loc = page.locator(sel).first
            if await loc.count() > 0 and await loc.is_visible():
                return loc
        except Exception:
            continue
    return None


async def _click_menu_overlay_by_labels(page: Any, labels: list[str] | tuple[str, ...]) -> str | None:
    """Click a model/reasoning option strictly inside the open Angular Material overlay menu."""
    for lbl in labels:
        loc = page.locator(
            f".cdk-overlay-pane [role='menuitem']:has-text('{lbl}'), "
            f".cdk-overlay-pane [role='menuitemradio']:has-text('{lbl}'), "
            f".cdk-overlay-pane [role='option']:has-text('{lbl}'), "
            f".mat-mdc-menu-panel button:has-text('{lbl}')"
        )
        try:
            cnt = await loc.count()
        except Exception:
            continue
        for idx in range(min(cnt, 4)):
            el = loc.nth(idx)
            try:
                if await el.is_visible():
                    await el.click(timeout=2500)
                    await asyncio.sleep(0.28)
                    return lbl
            except Exception:
                continue
    return None


async def select_model(page: Any, model: str) -> dict[str, Any]:
    """Open the Web Gemini model picker and choose the requested model (no-op if already selected)."""
    key = match_model_key(model)
    info = MODEL_OPTIONS[key]
    picker = await _find_visible_model_picker(page)
    if picker is None:
        return {"ok": False, "model": key, "error": "Model picker button not found"}

    try:
        cur_txt = (await picker.inner_text(timeout=2000) or "").strip().lower()
    except Exception:
        cur_txt = ""
    short_tag = key.replace("gemini-4-", "").strip()
    if short_tag and short_tag != "auto" and short_tag in cur_txt:
        return {"ok": True, "model": key, "display": info["display"], "already_selected": True}

    try:
        await picker.click(timeout=3000)
        await asyncio.sleep(0.35)
    except Exception as exc:
        return {"ok": False, "model": key, "error": str(exc)}

    picked = await _click_menu_overlay_by_labels(page, info["labels"])
    try:
        await page.keyboard.press("Escape")
    except Exception:
        pass
    if picked:
        return {"ok": True, "model": key, "display": info["display"], "matched_label": picked}
    return {"ok": False, "model": key, "error": f"Model option {info['display']!r} not found in menu"}


async def select_reasoning(page: Any, level: str) -> dict[str, Any]:
    """Open the model/thinking menu and select reasoning effort level (Low / Medium / High)."""
    key = match_reasoning_key(level)
    info = REASONING_OPTIONS[key]

    # Open picker menu if not already open
    menu_open = page.locator("[role='menu'], .mat-mdc-menu-panel, .cdk-overlay-pane").first
    need_open = True
    try:
        if await menu_open.count() > 0 and await menu_open.is_visible():
            need_open = False
    except Exception:
        need_open = True

    if need_open:
        picker = await _find_visible_model_picker(page)
        if picker is not None:
            try:
                await picker.click(timeout=3000)
                await asyncio.sleep(0.35)
            except Exception:
                pass

    picked = await _click_menu_overlay_by_labels(page, info["labels"])
    if not picked:
        # Click into the "Reasoning level" / "Thinking level" submenu header if present
        for hdr in REASONING_MENU_HEADERS:
            hloc = page.locator(
                f".cdk-overlay-pane button:has-text('{hdr}'), "
                f".cdk-overlay-pane [role='menuitem']:has-text('{hdr}'), "
                f".mat-mdc-menu-panel button:has-text('{hdr}')"
            ).first
            try:
                if await hloc.count() > 0 and await hloc.is_visible():
                    await hloc.click(timeout=2500)
                    await asyncio.sleep(0.3)
                    picked = await _click_menu_overlay_by_labels(page, info["labels"])
                    if picked:
                        break
            except Exception:
                continue

    try:
        await page.keyboard.press("Escape")
    except Exception:
        pass
    if picked:
        return {"ok": True, "reasoning": key, "matched_label": picked}
    return {"ok": False, "reasoning": key, "error": "Reasoning selector not visible"}


async def toggle_web_tool(page: Any, tool_key: str) -> dict[str, Any]:
    """Activate a native Web Gemini tool (direct chip OR '+' Tools menu + More tools submenu)."""
    clean_tool = (tool_key or "none").strip().lower()
    if clean_tool == "none" or clean_tool not in WEB_TOOL_LABELS:
        return {"ok": True, "tool": "none"}
    meta = WEB_TOOL_LABELS[clean_tool]

    applied = await _click_visible_by_labels(page, meta["labels"])
    if not applied and await _open_composer_plus_menu(page):
        if meta.get("submenu"):
            for sub_lbl in SUBMENU_LABELS:
                sloc = page.locator(f"[role='menuitem']:has-text('{sub_lbl}'), button:has-text('{sub_lbl}')").first
                try:
                    if await sloc.count() > 0 and await sloc.is_visible():
                        try:
                            await sloc.hover(timeout=2000)
                            await asyncio.sleep(0.35)
                        except Exception:
                            pass
                        applied = await _click_visible_by_labels(page, meta["labels"])
                        if not applied:
                            await sloc.click(timeout=2500)
                            await asyncio.sleep(0.4)
                            applied = await _click_visible_by_labels(page, meta["labels"])
                        if applied:
                            break
                except Exception:
                    continue
        else:
            applied = await _click_visible_by_labels(page, meta["labels"])

    try:
        await page.keyboard.press("Escape")
    except Exception:
        pass
    if applied:
        return {"ok": True, "tool": clean_tool, "display": meta["display"], "matched_label": applied}
    return {"ok": False, "tool": clean_tool, "error": f"Web tool {clean_tool!r} not found"}


async def async_maybe_confirm_deep_research(page: Any) -> bool:
    """In Deep Research mode, Web Gemini presents a plan with a 'Start research' button; click it once."""
    for lbl in DEEP_RESEARCH_CONFIRM_LABELS:
        loc = page.locator(f"button:has-text('{lbl}')")
        try:
            cnt = await loc.count()
        except Exception:
            continue
        for i in range(min(cnt, 3)):
            el = loc.nth(i)
            try:
                if await el.is_visible() and await el.is_enabled():
                    await el.click(timeout=3000)
                    await asyncio.sleep(0.8)
                    return True
            except Exception:
                continue
    return False


async def async_extract_immersive_panel(page: Any, *, max_chars: int = 48000) -> str:
    """Extract text from an open Deep Research or Canvas immersive side-panel."""
    for sel in (
        "deep-research-immersive-panel",
        "immersive-panel",
        "code-immersive-panel",
        "[data-test-id='immersive-panel']",
        ".immersive-editor",
    ):
        try:
            loc = page.locator(sel).first
            if await loc.count() > 0 and await loc.is_visible():
                txt = (await loc.inner_text(timeout=3000) or "").strip()
                if len(txt) > 80:
                    return txt[:max_chars]
        except Exception:
            continue
    return ""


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
