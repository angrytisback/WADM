//! Configurable, brand-neutral transactional e-mail template engine.
//!
//! Supports built-in English (`en`) and Turkish (`tr`) templates parameterized
//! by `app_name` and optional `support_email`, plus optional filesystem
//! overrides via `KORGAN__MAIL__TEMPLATE_DIR`.
//!
//! Directory layout when `template_dir` is set (checked in order):
//! 1. `<template_dir>/<locale>/<kind>.subject.txt` / `<kind>.txt` / `<kind>.html`
//! 2. `<template_dir>/<kind>.subject.txt` / `<kind>.txt` / `<kind>.html`
//! 3. Built-in default for `<locale>`
//!
//! Supported placeholders: `{{app_name}}`, `{{action_url}}`, `{{support_email}}`,
//! `{{expires_hours}}`. Values interpolated into HTML templates are HTML-escaped.

use std::path::{Component, Path, PathBuf};

/// Maximum permitted external template file size (256 KiB) to prevent memory exhaustion.
const MAX_TEMPLATE_FILE_BYTES: u64 = 256 * 1024;

/// Supported built-in locales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MailLocale {
    /// English (default).
    #[default]
    En,
    /// Turkish.
    Tr,
}

impl MailLocale {
    /// Parses a locale code (`"en"` or `"tr"`, case-insensitive).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        if s.trim().eq_ignore_ascii_case("tr") {
            Self::Tr
        } else {
            Self::En
        }
    }

    /// Lowercase ISO 639-1 code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Tr => "tr",
        }
    }
}

/// Transactional e-mail template kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailTemplateKind {
    /// E-mail address verification link.
    Verification,
    /// Password reset link.
    PasswordReset,
}

impl MailTemplateKind {
    /// Stable template name used for metrics and override filenames.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verification => "verification_email",
            Self::PasswordReset => "password_reset_email",
        }
    }
}

/// Rendered transactional e-mail content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMail {
    pub subject: String,
    pub text: String,
    pub html: String,
    pub kind: &'static str,
}

/// Brand-neutral transactional e-mail renderer.
#[derive(Debug, Clone)]
pub struct MailTemplateEngine {
    app_name: String,
    support_email: Option<String>,
    locale: MailLocale,
    template_dir: Option<PathBuf>,
}

impl Default for MailTemplateEngine {
    fn default() -> Self {
        Self {
            app_name: "Korgan".to_owned(),
            support_email: None,
            locale: MailLocale::En,
            template_dir: None,
        }
    }
}

impl MailTemplateEngine {
    /// Creates a new [`MailTemplateEngine`] from configuration values.
    #[must_use]
    pub fn new(
        app_name: impl Into<String>,
        support_email: Option<String>,
        default_locale: &str,
        template_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            app_name: app_name.into(),
            support_email: support_email.filter(|s| !s.trim().is_empty()),
            locale: MailLocale::parse(default_locale),
            template_dir,
        }
    }

    /// Renders a transactional e-mail for `kind`, `action_url`, and `expires_hours`.
    #[must_use]
    pub fn render(
        &self,
        kind: MailTemplateKind,
        action_url: &str,
        expires_hours: u64,
    ) -> RenderedMail {
        let (default_subject, default_text, default_html) =
            builtin_templates(self.locale, kind, self.support_email.is_some());

        let raw_subject = self
            .load_override(kind, "subject.txt")
            .unwrap_or_else(|| default_subject.to_owned());
        let raw_text = self
            .load_override(kind, "txt")
            .unwrap_or_else(|| default_text.to_owned());
        let raw_html = self
            .load_override(kind, "html")
            .unwrap_or_else(|| default_html.to_owned());

        let support = self.support_email.as_deref().unwrap_or("");
        let expires = expires_hours.to_string();

        // Defence in depth: a subject is a single header line. Strip any CR/LF that
        // an override template or interpolated value could smuggle in, so no
        // downstream transport (SMTP/API) can be fed a header-injection payload.
        let subject = interpolate(&raw_subject, &self.app_name, action_url, support, &expires)
            .replace(['\r', '\n'], " ")
            .trim()
            .to_owned();
        let text = interpolate(&raw_text, &self.app_name, action_url, support, &expires);
        let html = interpolate(
            &raw_html,
            &escape_html(&self.app_name),
            &escape_html(action_url),
            &escape_html(support),
            &expires,
        );

        RenderedMail {
            subject,
            text,
            html,
            kind: kind.as_str(),
        }
    }

    fn load_override(&self, kind: MailTemplateKind, ext: &str) -> Option<String> {
        let dir = self.template_dir.as_deref()?;
        if dir.components().any(|c| matches!(c, Component::ParentDir)) {
            tracing::warn!(
                template_dir = %dir.display(),
                "ignoring mail.template_dir containing parent-directory ('..') traversal"
            );
            return None;
        }
        let filename = format!("{}.{ext}", kind.as_str());
        let localized = dir.join(self.locale.as_str()).join(&filename);
        if let Some(content) = read_utf8_if_exists(dir, &localized) {
            return Some(content);
        }
        let fallback = dir.join(&filename);
        read_utf8_if_exists(dir, &fallback)
    }
}

/// Reads an override template, confined to `base_dir`.
///
/// * The resolved path must stay inside the canonical `base_dir`, so a symlink planted in
///   the template directory cannot make the engine read an arbitrary file.
/// * The size limit is enforced on the bytes actually read from the *opened* handle
///   (`take(MAX + 1)`), not on a prior `metadata()` call, so a file that grows between
///   the check and the read cannot exceed it.
/// * A missing file is silent (overrides are optional); every other refusal or I/O
///   failure is logged so a misconfigured directory is noticed rather than ignored.
fn read_utf8_if_exists(base_dir: &Path, path: &Path) -> Option<String> {
    use std::io::Read as _;

    let resolved = match std::fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "mail template could not be resolved");
            return None;
        }
    };
    let Ok(base) = std::fs::canonicalize(base_dir) else {
        tracing::warn!(dir = %base_dir.display(), "mail.template_dir could not be resolved");
        return None;
    };
    if !resolved.starts_with(&base) {
        tracing::warn!(
            path = %path.display(),
            "ignoring mail template that resolves outside mail.template_dir (symlink escape)"
        );
        return None;
    }

    let file = std::fs::File::open(&resolved).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_TEMPLATE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_TEMPLATE_FILE_BYTES {
        tracing::warn!(path = %path.display(), "ignoring oversized mail template");
        return None;
    }
    match String::from_utf8(buf) {
        Ok(content) => Some(content),
        Err(_) => {
            tracing::warn!(path = %path.display(), "ignoring mail template that is not valid UTF-8");
            None
        }
    }
}

/// Performs single-pass `{{placeholder}}` interpolation so replacement values
/// (e.g. `app_name` containing `{{action_url}}`) are never re-scanned or expanded.
fn interpolate(
    template: &str,
    app_name: &str,
    action_url: &str,
    support_email: &str,
    expires_hours: &str,
) -> String {
    let mut out = String::with_capacity(template.len() + action_url.len());
    let mut rest = template;

    while let Some(open_idx) = rest.find("{{") {
        if let Some(prefix) = rest.get(..open_idx) {
            out.push_str(prefix);
        }
        let Some(after_open) = rest.get(open_idx + 2..) else {
            break;
        };
        if let Some(close_idx) = after_open.find("}}") {
            let key = after_open.get(..close_idx).unwrap_or("");
            match key {
                "app_name" => out.push_str(app_name),
                "action_url" => out.push_str(action_url),
                "support_email" => out.push_str(support_email),
                "expires_hours" => out.push_str(expires_hours),
                _ => {
                    out.push_str("{{");
                    out.push_str(key);
                    out.push_str("}}");
                }
            }
            rest = after_open.get(close_idx + 2..).unwrap_or("");
        } else {
            out.push_str("{{");
            out.push_str(after_open);
            rest = "";
            break;
        }
    }

    out.push_str(rest);
    out
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            other => escaped.push(other),
        }
    }
    escaped
}

const fn builtin_templates(
    locale: MailLocale,
    kind: MailTemplateKind,
    has_support: bool,
) -> (&'static str, &'static str, &'static str) {
    match (locale, kind, has_support) {
        (MailLocale::En, MailTemplateKind::Verification, false) => (
            "{{app_name}}: Verify your email address",
            "Please verify your email address for {{app_name}} by visiting:\n{{action_url}}\n\nThis link will expire in {{expires_hours}} hours.",
            "<p>Please verify your email address for <strong>{{app_name}}</strong> by clicking <a href=\"{{action_url}}\">here</a>.</p><p>This link will expire in {{expires_hours}} hours.</p>",
        ),
        (MailLocale::En, MailTemplateKind::Verification, true) => (
            "{{app_name}}: Verify your email address",
            "Please verify your email address for {{app_name}} by visiting:\n{{action_url}}\n\nThis link will expire in {{expires_hours}} hours.\nNeed help? Contact {{support_email}}.",
            "<p>Please verify your email address for <strong>{{app_name}}</strong> by clicking <a href=\"{{action_url}}\">here</a>.</p><p>This link will expire in {{expires_hours}} hours.</p><p>Need help? Contact <a href=\"mailto:{{support_email}}\">{{support_email}}</a>.</p>",
        ),
        (MailLocale::En, MailTemplateKind::PasswordReset, false) => (
            "{{app_name}}: Reset your password",
            "You requested a password reset for {{app_name}}. Visit the link below to set a new password:\n{{action_url}}\n\nThis link will expire in {{expires_hours}} hour(s).\nIf you did not request this, you can ignore this email.",
            "<p>You requested a password reset for <strong>{{app_name}}</strong>. Click <a href=\"{{action_url}}\">here</a> to set a new password.</p><p>This link will expire in {{expires_hours}} hour(s).</p><p>If you did not request this, you can ignore this email.</p>",
        ),
        (MailLocale::En, MailTemplateKind::PasswordReset, true) => (
            "{{app_name}}: Reset your password",
            "You requested a password reset for {{app_name}}. Visit the link below to set a new password:\n{{action_url}}\n\nThis link will expire in {{expires_hours}} hour(s).\nIf you did not request this, you can ignore this email or contact {{support_email}}.",
            "<p>You requested a password reset for <strong>{{app_name}}</strong>. Click <a href=\"{{action_url}}\">here</a> to set a new password.</p><p>This link will expire in {{expires_hours}} hour(s).</p><p>If you did not request this, you can ignore this email or contact <a href=\"mailto:{{support_email}}\">{{support_email}}</a>.</p>",
        ),
        (MailLocale::Tr, MailTemplateKind::Verification, false) => (
            "{{app_name}}: E-posta adresinizi doğrulayın",
            "{{app_name}} hesabınız için e-posta adresinizi doğrulamak üzere aşağıdaki bağlantıyı ziyaret edin:\n{{action_url}}\n\nBu bağlantı {{expires_hours}} saat içinde sona erecektir.",
            "<p><strong>{{app_name}}</strong> hesabınız için e-posta adresinizi doğrulamak üzere <a href=\"{{action_url}}\">buraya tıklayın</a>.</p><p>Bu bağlantı {{expires_hours}} saat içinde sona erecektir.</p>",
        ),
        (MailLocale::Tr, MailTemplateKind::Verification, true) => (
            "{{app_name}}: E-posta adresinizi doğrulayın",
            "{{app_name}} hesabınız için e-posta adresinizi doğrulamak üzere aşağıdaki bağlantıyı ziyaret edin:\n{{action_url}}\n\nBu bağlantı {{expires_hours}} saat içinde sona erecektir.\nYardım için: {{support_email}}",
            "<p><strong>{{app_name}}</strong> hesabınız için e-posta adresinizi doğrulamak üzere <a href=\"{{action_url}}\">buraya tıklayın</a>.</p><p>Bu bağlantı {{expires_hours}} saat içinde sona erecektir.</p><p>Yardım için: <a href=\"mailto:{{support_email}}\">{{support_email}}</a></p>",
        ),
        (MailLocale::Tr, MailTemplateKind::PasswordReset, false) => (
            "{{app_name}}: Parolanızı sıfırlayın",
            "{{app_name}} hesabınız için parola sıfırlama talebinde bulundunuz. Yeni parola belirlemek için aşağıdaki bağlantıyı ziyaret edin:\n{{action_url}}\n\nBu bağlantı {{expires_hours}} saat içinde sona erecektir.\nBu talebi siz oluşturmadıysanız bu e-postayı yok sayabilirsiniz.",
            "<p><strong>{{app_name}}</strong> hesabınız için parola sıfırlama talebinde bulundunuz. Yeni parola belirlemek için <a href=\"{{action_url}}\">buraya tıklayın</a>.</p><p>Bu bağlantı {{expires_hours}} saat içinde sona erecektir.</p><p>Bu talebi siz oluşturmadıysanız bu e-postayı yok sayabilirsiniz.</p>",
        ),
        (MailLocale::Tr, MailTemplateKind::PasswordReset, true) => (
            "{{app_name}}: Parolanızı sıfırlayın",
            "{{app_name}} hesabınız için parola sıfırlama talebinde bulundunuz. Yeni parola belirlemek için aşağıdaki bağlantıyı ziyaret edin:\n{{action_url}}\n\nBu bağlantı {{expires_hours}} saat içinde sona erecektir.\nBu talebi siz oluşturmadıysanız bu e-postayı yok sayabilir veya {{support_email}} ile iletişime geçebilirsiniz.",
            "<p><strong>{{app_name}}</strong> hesabınız için parola sıfırlama talebinde bulundunuz. Yeni parola belirlemek için <a href=\"{{action_url}}\">buraya tıklayın</a>.</p><p>Bu bağlantı {{expires_hours}} saat içinde sona erecektir.</p><p>Bu talebi siz oluşturmadıysanız bu e-postayı yok sayabilir veya <a href=\"mailto:{{support_email}}\">{{support_email}}</a> ile iletişime geçebilirsiniz.</p>",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_never_contains_line_breaks() {
        let engine = MailTemplateEngine::new("Acme\r\nBcc: evil@x.example", None, "en", None);
        let mail = engine.render(MailTemplateKind::Verification, "https://a.example/t", 24);
        assert!(!mail.subject.contains('\r'));
        assert!(!mail.subject.contains('\n'));
    }

    #[test]
    fn renders_english_and_turkish_with_brand_and_support() {
        let en = MailTemplateEngine::new(
            "Acme Auth",
            Some("help@acme.example".to_owned()),
            "en",
            None,
        );
        let mail = en.render(
            MailTemplateKind::Verification,
            "https://acme.example/verify?t=1",
            24,
        );
        assert_eq!(mail.subject, "Acme Auth: Verify your email address");
        assert!(mail.text.contains("Acme Auth"));
        assert!(mail.text.contains("help@acme.example"));
        assert!(mail.html.contains("mailto:help@acme.example"));

        let tr = MailTemplateEngine::new("Acme Kimlik", None, "TR", None);
        let tr_mail = tr.render(
            MailTemplateKind::PasswordReset,
            "https://acme.example/reset?t=2",
            1,
        );
        assert_eq!(tr_mail.subject, "Acme Kimlik: Parolanızı sıfırlayın");
        assert!(tr_mail.text.contains("Acme Kimlik"));
        assert!(tr_mail.html.contains("parola sıfırlama"));
    }

    #[test]
    fn escapes_html_in_app_name_and_action_url() {
        let engine = MailTemplateEngine::new("<script>x</script>", None, "en", None);
        let mail = engine.render(
            MailTemplateKind::Verification,
            "https://example.com/?a=1&b=\"x\"",
            24,
        );
        assert!(!mail.html.contains("<script>"));
        assert!(mail.html.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(mail.html.contains("&amp;b=&quot;x&quot;"));
    }

    #[test]
    fn loads_external_template_override_from_directory() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("korgan-tpl-test-{}", uuid::Uuid::now_v7()));
        let tr_dir = tmp.join("tr");
        std::fs::create_dir_all(&tr_dir)?;
        std::fs::write(
            tr_dir.join("verification_email.subject.txt"),
            "Özel Konu - {{app_name}}",
        )?;
        std::fs::write(
            tr_dir.join("verification_email.txt"),
            "Merhaba {{app_name}}: {{action_url}}",
        )?;

        let engine = MailTemplateEngine::new("BrandX", None, "tr", Some(tmp.clone()));
        let rendered = engine.render(MailTemplateKind::Verification, "https://brandx/v", 12);
        assert_eq!(rendered.subject, "Özel Konu - BrandX");
        assert_eq!(rendered.text, "Merhaba BrandX: https://brandx/v");

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn template_symlink_escaping_the_directory_is_ignored() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = std::env::temp_dir().join(format!("korgan-tpl-sym-{}", uuid::Uuid::now_v7()));
        let dir = root.join("templates");
        let outside = root.join("secret.txt");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(&outside, "TOP-SECRET {{action_url}}")?;
        std::os::unix::fs::symlink(&outside, dir.join("verification_email.txt"))?;
        // A legitimate sibling override must keep working.
        std::fs::write(
            dir.join("verification_email.subject.txt"),
            "Subject {{app_name}}",
        )?;

        let engine = MailTemplateEngine::new("BrandX", None, "en", Some(dir));
        let rendered = engine.render(MailTemplateKind::Verification, "https://x/v", 1);
        assert!(
            !rendered.text.contains("TOP-SECRET"),
            "a symlink escaping template_dir must not be followed"
        );
        assert_eq!(rendered.subject, "Subject BrandX");

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn oversized_template_override_is_ignored() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("korgan-tpl-big-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir)?;
        let big = "A".repeat(usize::try_from(MAX_TEMPLATE_FILE_BYTES)? + 1);
        std::fs::write(dir.join("verification_email.txt"), &big)?;

        let engine = MailTemplateEngine::new("BrandX", None, "en", Some(dir.clone()));
        let rendered = engine.render(MailTemplateKind::Verification, "https://x/v", 1);
        assert!(
            !rendered.text.starts_with("AAAA"),
            "an override above the size limit must fall back to the built-in template"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
