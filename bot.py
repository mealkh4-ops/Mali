#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ربات روبیکا سامانه مالی پایگاه؛ منبع احراز هویت و اطلاعات، وب‌سایت اصلی است."""
import os, re, time, logging
from typing import Any, Dict, Optional
import requests

BOT_TOKEN = os.getenv("RUBIKA_BOT_TOKEN", "").strip()
SITE_URL = os.getenv("SITE_URL", "https://mali-me0f.onrender.com").rstrip("/")
RUBIKA_API_BASE = os.getenv("RUBIKA_API_BASE", "https://botapi.rubika.ir/v3").rstrip("/")
TIMEOUT = 25
SESSION_TTL = 12 * 60 * 60
FLOW_TTL = 10 * 60
MAX_LOGIN_ATTEMPTS = 5
LOCK_SECONDS = 15 * 60
logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("paygah-rubika")

# نشست‌ها و مراحل ورود فقط در حافظه‌اند؛ رمز عبور روی دیسک ذخیره نمی‌شود.
site_sessions: Dict[str, requests.Session] = {}
profiles: Dict[str, dict] = {}
flows: Dict[str, dict] = {}
failures: Dict[str, dict] = {}
offset_id: Optional[str] = None


def norm_digits(value: Any) -> str:
    s = str(value or "")
    s = s.translate(str.maketrans("۰۱۲۳۴۵۶۷۸۹", "0123456789"))
    return s.translate(str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789"))


def fa_num(value: Any) -> str:
    return norm_digits(value).translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))


def money(value: Any) -> str:
    try:
        n = int(float(value or 0))
    except (TypeError, ValueError):
        n = 0
    return fa_num(f"{n:,}") + " تومان"


def jalali_date(value: Any) -> str:
    if not value:
        return "ثبت نشده"
    try:
        gy, gm, gd = map(int, str(value)[:10].split("-"))
        gdm = [0,31,59,90,120,151,181,212,243,273,304,334]
        gy2 = gy + 1 if gm > 2 else gy
        days = 355666 + 365*gy + (gy2+3)//4 - (gy2+99)//100 + (gy2+399)//400 + gd + gdm[gm-1]
        jy = -1595 + 33*(days//12053); days %= 12053
        jy += 4*(days//1461); days %= 1461
        if days > 365:
            jy += (days-1)//365; days = (days-1)%365
        if days < 186:
            jm, jd = 1 + days//31, 1 + days%31
        else:
            jm, jd = 7 + (days-186)//30, 1 + (days-186)%30
        return fa_num(f"{jy:04d}/{jm:02d}/{jd:02d}")
    except Exception:
        return str(value)


def keypad(rows):
    return {"rows": [{"buttons": [{"id": bid, "type": "Simple", "button_text": label}
                                   for label, bid in row]} for row in rows]}


def menu(is_admin=False):
    rows = [[("💳 مشاهده بدهی من", "MY_DEBTS"), ("🔄 بروزرسانی", "REFRESH")]]
    if is_admin:
        rows.append([("📊 مجموع بدهی کل", "ADMIN_TOTAL")])
    rows.append([("🌐 ورود به سایت", "WEBSITE"), ("🚪 خروج", "LOGOUT")])
    return keypad(rows)


def rubika(method: str, payload: dict):
    r = requests.post(f"{RUBIKA_API_BASE}/{BOT_TOKEN}/{method}", json=payload, timeout=TIMEOUT)
    r.raise_for_status()
    body = r.json()
    if body.get("status") != "OK":
        raise RuntimeError(f"Rubika API {method}: {body.get('status')}")
    return body.get("data") or {}


def send(chat_id: str, text: str, inline=None):
    payload = {"chat_id": str(chat_id), "text": text}
    if inline:
        payload["inline_keypad"] = inline
    rubika("sendMessage", payload)


def new_site_session():
    s = requests.Session()
    s.headers.update({"User-Agent": "PaygahRubikaBot/1.0", "Accept": "application/json", "Content-Type": "application/json"})
    return s


def close_login(chat_id: str):
    s = site_sessions.pop(chat_id, None)
    if s:
        try: s.post(SITE_URL + "/api/auth/logout", timeout=8)
        except Exception: pass
        s.close()
    profiles.pop(chat_id, None)
    flows.pop(chat_id, None)


def site_login(chat_id: str, phone: str, password: str):
    s = new_site_session()
    r = s.post(SITE_URL + "/api/auth/login", json={"phone": phone, "password": password}, timeout=TIMEOUT)
    if r.status_code == 401:
        s.close(); return None, "شماره موبایل یا رمز عبور صحیح نیست."
    if r.status_code in (403, 429):
        s.close(); return None, "ورود موقتاً محدود شده است. کمی بعد دوباره تلاش کنید."
    r.raise_for_status()
    user = r.json().get("user")
    if not user or not user.get("id"):
        s.close(); return None, "پاسخ ورود سایت معتبر نبود."
    # دریافت داشبورد با همان کوکی نشست؛ نقش مدیر و گزارش‌ها را خود سایت تعیین می‌کند.
    d = s.get(SITE_URL + "/api/dashboard", timeout=TIMEOUT)
    if d.status_code in (401, 403):
        s.close(); return None, "سایت اجازه دسترسی به گزارش حساب را نداد."
    d.raise_for_status()
    old = site_sessions.pop(chat_id, None)
    if old: old.close()
    site_sessions[chat_id] = s
    profiles[chat_id] = {"user": user, "logged_at": time.time(), "is_admin": user.get("role") == "admin"}
    return d.json(), None


def dashboard(chat_id: str):
    s, p = site_sessions.get(chat_id), profiles.get(chat_id)
    if not s or not p:
        return None, "ابتدا وارد حساب خود شوید."
    if time.time() - p["logged_at"] > SESSION_TTL:
        close_login(chat_id); return None, "اعتبار نشست به پایان رسیده است؛ دوباره وارد شوید."
    r = s.get(SITE_URL + "/api/dashboard", timeout=TIMEOUT)
    if r.status_code in (401, 403):
        close_login(chat_id); return None, "نشست ورود منقضی شده یا دسترسی حساب تغییر کرده است؛ دوباره وارد شوید."
    r.raise_for_status()
    return r.json(), None


def my_report(chat_id: str, data: dict) -> str:
    p = profiles[chat_id]
    user = p["user"]
    if p["is_admin"]:
        debts, total = data.get("myDebts", []), data.get("myTotal", 0)
    else:
        debts, total = data.get("debts", []), data.get("total", 0)
    out = [f"👤 گزارش مالی {user.get('name', 'کاربر')}", "━━━━━━━━━━━━━━━━━━",
           f"💰 مجموع مانده بدهی شما: {money(total)}", f"📌 تعداد موارد بدهی: {fa_num(len(debts))}", ""]
    if not debts:
        out.append("✅ در حال حاضر بدهیِ ثبت‌شده و تسویه‌نشده‌ای برای حساب شما وجود ندارد.")
    else:
        for i, d in enumerate(debts, 1):
            out += [f"{fa_num(i)}. 📍 {d.get('title') or 'بدون عنوان'}",
                    f"   📅 تاریخ برنامه: {jalali_date(d.get('event_date'))}",
                    f"   💳 مبلغ بدهی: {money(d.get('amount'))}",
                    f"   پرداخت‌شده: {money(d.get('paid_amount'))}",
                    f"   🔴 مانده: {money(d.get('remaining'))}", ""]
    out += ["━━━━━━━━━━━━━━━━━━", "🌐 مشاهده جزئیات بیشتر در سایت:", SITE_URL]
    return "\n".join(out)


def admin_report(data: dict) -> str:
    return "\n".join(["📊 گزارش کلی سامانه مالی", "━━━━━━━━━━━━━━━━━━",
        f"💰 مجموع کل مانده بدهی‌ها: {money(data.get('total'))}",
        f"🧾 تعداد بدهی‌های باز: {fa_num(data.get('debtCount', 0))}",
        f"👥 تعداد حساب‌های فعال: {fa_num(data.get('peopleCount', 0))}",
        f"📅 تعداد برنامه‌های فعال: {fa_num(data.get('eventCount', 0))}", "",
        "این آمار مستقیماً از سامانه مالی دریافت شده است.",
        "🌐 مشاهده جزئیات بیشتر در سایت:", SITE_URL])


def home(chat_id: str):
    p = profiles.get(chat_id)
    if not p:
        send(chat_id, "👋 به ربات سامانه مالی پایگاه شهدای گمنام خوش آمدید.\n\n"
             "برای مشاهده بدهی‌ها، با شماره موبایل و رمز فعلی ورود به سایت وارد شوید.\n"
             "🔐 اطلاعات ورود را فقط در گفتگوی خصوصی ربات ارسال کنید. رمز در ربات ذخیره نمی‌شود.\n\n"
             "🌐 سایت: " + SITE_URL,
             keypad([[('🔐 ورود به حساب', 'LOGIN')], [('🌐 ورود به سایت', 'WEBSITE')]]))
    else:
        role = "مدیر سامانه" if p["is_admin"] else "کاربر"
        msg = f"سلام {p['user'].get('name', 'کاربر')} عزیز 🌷\nورود شما موفق بود. نوع حساب: {role}\nاز دکمه‌های زیر استفاده کنید.\n🌐 جزئیات بیشتر: {SITE_URL}"
        if p["user"].get("mustChangePassword"):
            msg += "\n⚠️ رمز اولیه حساب هنوز تغییر نکرده است؛ برای امنیت بیشتر آن را در سایت تغییر دهید."
        send(chat_id, msg, menu(p["is_admin"]))


def begin_login(chat_id: str):
    flows[chat_id] = {"step": "phone", "created": time.time()}
    send(chat_id, "🔐 ورود به سامانه مالی\n\nشماره موبایل ثبت‌شده در سایت را ارسال کنید.\nنمونه: 09123456789\n\nاطلاعات را فقط در گفتگوی خصوصی ربات ارسال کنید.",
         keypad([[('انصراف', 'CANCEL')], [('🌐 سایت', 'WEBSITE')]]))


def locked(chat_id: str) -> bool:
    f = failures.get(chat_id)
    if not f: return False
    if f.get("until", 0) <= time.time():
        failures.pop(chat_id, None); return False
    return True


def failed_login(chat_id: str):
    f = failures.setdefault(chat_id, {"count": 0, "until": 0})
    f["count"] += 1
    if f["count"] >= MAX_LOGIN_ATTEMPTS:
        f["count"], f["until"] = 0, time.time() + LOCK_SECONDS


def parse_update(update: dict):
    m = update.get("new_message") or update.get("inline_message") or {}
    chat = update.get("chat_id") or m.get("chat_id") or m.get("sender_id")
    txt = str(m.get("text") or "")
    aux = m.get("aux_data") or update.get("aux_data") or {}
    bid = aux.get("button_id", "") if isinstance(aux, dict) else ""
    return str(chat or ""), txt, str(bid or "").upper()


def handle(update: dict):
    chat, txt, action = parse_update(update)
    if not chat: return

    if action == "CANCEL":
        flows.pop(chat, None); send(chat, "عملیات لغو شد.", menu(bool(profiles.get(chat, {}).get("is_admin")))); return
    if action == "LOGIN": begin_login(chat); return
    if action == "WEBSITE":
        send(chat, "🌐 برای ورود و مشاهده جزئیات کامل به سایت مراجعه کنید:\n" + SITE_URL); return
    if action == "LOGOUT":
        close_login(chat); send(chat, "از حساب خارج شدید.", keypad([[('🔐 ورود مجدد', 'LOGIN')], [('🌐 سایت', 'WEBSITE')]])); return
    if action in ("MY_DEBTS", "REFRESH", "ADMIN_TOTAL"):
        p = profiles.get(chat)
        if not p:
            send(chat, "نشست فعالی پیدا نشد. دوباره وارد شوید.", keypad([[('🔐 ورود', 'LOGIN')]])); return
        data, err = dashboard(chat)
        if err:
            send(chat, err, keypad([[('🔐 ورود مجدد', 'LOGIN')]])); return
        if action == "ADMIN_TOTAL":
            if not p["is_admin"]:
                send(chat, "⛔ این بخش فقط برای مدیران سامانه فعال است."); return
            send(chat, admin_report(data), menu(True))
        else:
            send(chat, my_report(chat, data), menu(p["is_admin"]))
        return

    state = flows.get(chat)
    if state:
        if time.time() - state.get("created", 0) > FLOW_TTL:
            flows.pop(chat, None); send(chat, "زمان ورود به پایان رسید. دوباره تلاش کنید.", keypad([[('🔐 ورود', 'LOGIN')]])); return
        if state["step"] == "phone":
            phone = re.sub(r"\D", "", norm_digits(txt))
            if not 10 <= len(phone) <= 13:
                send(chat, "شماره موبایل معتبر نیست؛ دوباره وارد کنید."); return
            state.update(step="password", phone=phone, created=time.time())
            send(chat, "اکنون رمز فعلی ورود به سایت را ارسال کنید. اگر رمز سایت را تغییر داده‌اید، همان رمز جدید را وارد کنید.\n\n⚠️ رمز را در گروه ارسال نکنید.", keypad([[('انصراف', 'CANCEL')]])); return
        if state["step"] == "password":
            if locked(chat):
                mins = max(1, int((failures[chat]["until"] - time.time()) // 60))
                send(chat, f"ورود موقتاً محدود شده است؛ حدود {fa_num(mins)} دقیقه دیگر تلاش کنید."); return
            phone = state.get("phone", "")
            flows.pop(chat, None)
            password = txt
            try:
                data, err = site_login(chat, phone, password)
            except requests.RequestException:
                log.exception("خطای ارتباط با سایت در زمان ورود")
                send(chat, "ارتباط با سایت برقرار نشد. چند دقیقه دیگر دوباره تلاش کنید."); return
            except Exception:
                log.exception("خطای غیرمنتظره در ورود سایت")
                send(chat, "ورود انجام نشد؛ خطای ارتباط با سامانه رخ داد."); return
            finally:
                password = None
            if err:
                failed_login(chat)
                send(chat, err + "\nبرای تلاش دوباره دکمه ورود را بزنید.", keypad([[('🔐 تلاش دوباره', 'LOGIN')]])); return
            failures.pop(chat, None)
            p = profiles[chat]
            send(chat, "✅ ورود با موفقیت انجام شد.", menu(p["is_admin"]))
            send(chat, my_report(chat, data), menu(p["is_admin"]))
            if p["user"].get("mustChangePassword"):
                send(chat, "⚠️ رمز اولیه حساب هنوز تغییر نکرده است. پیشنهاد می‌شود آن را در سایت تغییر دهید:\n" + SITE_URL)
            return

    cmd = txt.strip().lower()
    if cmd in ("/start", "start", "شروع", "منو", "منوی اصلی", "/menu"):
        home(chat); return
    if cmd in ("/login", "ورود"):
        begin_login(chat); return
    if cmd in ("/logout", "خروج"):
        close_login(chat); send(chat, "از حساب خارج شدید.", keypad([[('🔐 ورود', 'LOGIN')]])); return
    if cmd in ("/help", "راهنما"):
        send(chat, "راهنمای ربات:\n۱) ورود با شماره موبایل و رمز فعلی سایت\n۲) مشاهده مجموع و جزئیات بدهی خود\n۳) مدیران می‌توانند مجموع بدهی کل را ببینند\n🌐 جزئیات بیشتر: " + SITE_URL,
             keypad([[('🔐 ورود', 'LOGIN')], [('🌐 سایت', 'WEBSITE')]])); return
    if chat not in profiles:
        home(chat)
    else:
        send(chat, "از دکمه‌های زیر استفاده کنید.", menu(profiles[chat]["is_admin"]))


def poll():
    global offset_id
    payload = {"limit": 100}
    if offset_id: payload["offset_id"] = offset_id
    result = rubika("getUpdates", payload)
    for update in result.get("updates", []) or []:
        if isinstance(update, dict):
            try: handle(update)
            except Exception: log.exception("پردازش یک به‌روزرسانی ناموفق بود؛ محتوای پیام ثبت نشد.")
    if result.get("next_offset_id"):
        offset_id = str(result["next_offset_id"])


def main():
    if not BOT_TOKEN:
        raise SystemExit("ابتدا متغیر محیطی RUBIKA_BOT_TOKEN را تنظیم کنید.")
    rubika("getMe", {})
    log.info("ربات سامانه مالی اجرا شد؛ حالت دریافت Polling فعال است.")
    while True:
        try:
            poll(); time.sleep(1)
        except KeyboardInterrupt:
            log.info("ربات متوقف شد."); break
        except requests.RequestException:
            log.exception("خطای شبکه؛ تلاش مجدد پس از ۵ ثانیه."); time.sleep(5)
        except Exception:
            log.exception("خطای حلقه اصلی؛ تلاش مجدد پس از ۵ ثانیه."); time.sleep(5)


if __name__ == "__main__":
    main()
