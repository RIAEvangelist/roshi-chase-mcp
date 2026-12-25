/* 10-locale auto-detection and accessible UI helpers for Roshi's Chase Bank MCP docs */
(function () {
  "use strict";

  const SITE_LOCALES = {
    en: {
      dir: "ltr",
      skip_to_content: "Skip to main content",
      nav_home: "Home",
      nav_capabilities: "Capabilities",
      nav_setup: "Setup & CLI",
      nav_security: "Read-Only Security",
      nav_github: "GitHub ↗",
      lang_label: "Language"
    },
    es: {
      dir: "ltr",
      skip_to_content: "Saltar al contenido principal",
      nav_home: "Inicio",
      nav_capabilities: "Capacidades",
      nav_setup: "Configuración y CLI",
      nav_security: "Seguridad Solo Lectura",
      nav_github: "GitHub ↗",
      lang_label: "Idioma"
    },
    "zh-Hans": {
      dir: "ltr",
      skip_to_content: "跳到主要内容",
      nav_home: "首页",
      nav_capabilities: "功能",
      nav_setup: "配置与 CLI",
      nav_security: "只读安全",
      nav_github: "GitHub ↗",
      lang_label: "语言"
    },
    hi: {
      dir: "ltr",
      skip_to_content: "मुख्य सामग्री पर जाएं",
      nav_home: "होम",
      nav_capabilities: "क्षमताएं",
      nav_setup: "सेटअप और CLI",
      nav_security: "रीड-ओनली सुरक्षा",
      nav_github: "GitHub ↗",
      lang_label: "भाषा"
    },
    ar: {
      dir: "rtl",
      skip_to_content: "تخطي إلى المحتوى الرئيسي",
      nav_home: "الرئيسية",
      nav_capabilities: "القدرات",
      nav_setup: "الإعداد و CLI",
      nav_security: "أمان القراءة فقط",
      nav_github: "GitHub ↗",
      lang_label: "اللغة"
    },
    pt: {
      dir: "ltr",
      skip_to_content: "Ir para o conteúdo principal",
      nav_home: "Início",
      nav_capabilities: "Recursos",
      nav_setup: "Configuração e CLI",
      nav_security: "Segurança Somente Leitura",
      nav_github: "GitHub ↗",
      lang_label: "Idioma"
    },
    fr: {
      dir: "ltr",
      skip_to_content: "Aller au contenu principal",
      nav_home: "Accueil",
      nav_capabilities: "Capacités",
      nav_setup: "Configuration & CLI",
      nav_security: "Sécurité Lecture Seule",
      nav_github: "GitHub ↗",
      lang_label: "Langue"
    },
    ja: {
      dir: "ltr",
      skip_to_content: "メインコンテンツへ移動",
      nav_home: "ホーム",
      nav_capabilities: "機能",
      nav_setup: "設定と CLI",
      nav_security: "読み取り専用セキュリティ",
      nav_github: "GitHub ↗",
      lang_label: "言語"
    },
    ko: {
      dir: "ltr",
      skip_to_content: "본문으로 건너뛰기",
      nav_home: "홈",
      nav_capabilities: "기능",
      nav_setup: "설정 및 CLI",
      nav_security: "읽기 전용 보안",
      nav_github: "GitHub ↗",
      lang_label: "언어"
    },
    de: {
      dir: "ltr",
      skip_to_content: "Zum Hauptinhalt springen",
      nav_home: "Start",
      nav_capabilities: "Funktionen",
      nav_setup: "Einrichtung & CLI",
      nav_security: "Schreibgeschützte Sicherheit",
      nav_github: "GitHub ↗",
      lang_label: "Sprache"
    }
  };

  const LOCALE_LABELS = {
    en: "English",
    es: "Español",
    "zh-Hans": "简体中文",
    hi: "हिन्दी",
    ar: "العربية",
    pt: "Português",
    fr: "Français",
    ja: "日本語",
    ko: "한국어",
    de: "Deutsch"
  };

  const STORAGE_KEY = "roshi_chase_site_lang";

  function resolveLocale(candidates) {
    const list = Array.isArray(candidates) ? candidates : [candidates];
    for (const raw of list) {
      if (!raw || typeof raw !== "string") continue;
      const tag = raw.trim();
      if (!tag) continue;
      if (SITE_LOCALES[tag]) return tag;
      const lower = tag.toLowerCase();
      for (const key of Object.keys(SITE_LOCALES)) {
        if (key.toLowerCase() === lower) return key;
      }
      try {
        const loc = typeof Intl !== "undefined" && Intl.Locale ? new Intl.Locale(tag) : null;
        if (loc) {
          if (loc.language === "zh") return "zh-Hans";
          if (SITE_LOCALES[loc.language]) return loc.language;
        }
      } catch (_) {}
      const base = lower.split("-")[0];
      if (base === "zh") return "zh-Hans";
      if (SITE_LOCALES[base]) return base;
    }
    return "en";
  }

  function detectInitialLocale() {
    try {
      const urlLang = new URLSearchParams(window.location.search).get("lang");
      if (urlLang) return resolveLocale(urlLang);
    } catch (_) {}
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved) return resolveLocale(saved);
    } catch (_) {}
    const navList = [];
    if (typeof navigator !== "undefined") {
      if (Array.isArray(navigator.languages)) navList.push(...navigator.languages);
      if (navigator.language) navList.push(navigator.language);
    }
    return resolveLocale(navList);
  }

  function applyLocale(localeCode, persist) {
    const code = resolveLocale(localeCode);
    const dict = SITE_LOCALES[code] || SITE_LOCALES.en;
    document.documentElement.lang = code;
    document.documentElement.dir = dict.dir || "ltr";
    if (persist) {
      try { window.localStorage.setItem(STORAGE_KEY, code); } catch (_) {}
    }

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key && dict[key]) {
        el.textContent = dict[key];
      }
    });

    const sel = document.getElementById("site-lang-select");
    if (sel && sel.value !== code) sel.value = code;
    const lbl = document.getElementById("site-lang-label");
    if (lbl) lbl.textContent = dict.lang_label || "Language";
    return code;
  }

  function injectLanguageSwitcher(currentCode) {
    const nav = document.querySelector("nav");
    if (!nav || document.getElementById("site-lang-select")) return;

    const wrap = document.createElement("div");
    wrap.className = "lang-picker";

    const label = document.createElement("label");
    label.id = "site-lang-label";
    label.className = "sr-only";
    label.setAttribute("for", "site-lang-select");
    label.textContent = (SITE_LOCALES[currentCode] || SITE_LOCALES.en).lang_label;

    const select = document.createElement("select");
    select.id = "site-lang-select";
    select.className = "site-lang-select";
    select.setAttribute("aria-label", "Language");

    Object.keys(SITE_LOCALES).forEach((code) => {
      const opt = document.createElement("option");
      opt.value = code;
      opt.textContent = LOCALE_LABELS[code] || code;
      if (code === currentCode) opt.selected = true;
      select.appendChild(opt);
    });

    select.addEventListener("change", () => applyLocale(select.value, true));
    wrap.appendChild(label);
    wrap.appendChild(select);
    nav.appendChild(wrap);
  }

  window.RoshiChaseSiteI18n = {
    locales: Object.keys(SITE_LOCALES),
    resolveLocale: resolveLocale,
    applyLocale: applyLocale
  };

  document.addEventListener("DOMContentLoaded", () => {
    const initialLocale = detectInitialLocale();
    injectLanguageSwitcher(initialLocale);
    applyLocale(initialLocale, false);
  });
})();
