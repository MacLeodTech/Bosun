//! Recording a login: the browser opens the login page, types the credentials into its form, submits it, and
//! reports the requests it made. The credentials are the caller's (opened from the vault on the server); they go into
//! the page and nowhere else. [`LoginFill`] never prints them, and the reply of the page script does not echo them.

use serde_json::Value;

/// The credentials to type into a login form.
#[derive(Clone)]
pub struct LoginFill {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for LoginFill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginFill(..)")
    }
}

/// What the page script answers with.
pub const SUBMITTED: &str = "submitted";
pub const NO_PASSWORD_FIELD: &str = "no_password_field";
pub const NO_USERNAME_FIELD: &str = "no_username_field";

/// The script that fills in and submits the first form with a password field (or, with no form, the page's first
/// password input). It sets values through the native setter so frameworks see the input. The credentials are
/// embedded as JSON string literals (so no value can end the string and add code).
pub fn fill_script(fill: &LoginFill) -> String {
    // JSON is not quite a JavaScript subset for U+2028 and U+2029 inside a string; escape them.
    let lit = |s: &str| {
        Value::String(s.to_string())
            .to_string()
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029")
    };
    format!(
        r#"(() => {{
  const u = {}, p = {};
  const pw = document.querySelector('input[type=password]');
  if (!pw) return '{NO_PASSWORD_FIELD}';
  const form = pw.form;
  const inputs = form ? Array.from(form.elements) : Array.from(document.querySelectorAll('input'));
  let user = null;
  for (const e of inputs) {{
    if (e === pw) break;
    if (e.tagName === 'INPUT' && ['text', 'email', 'tel', ''].includes(e.type)) user = e;
  }}
  if (!user) return '{NO_USERNAME_FIELD}';
  const set = (el, v) => {{
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, v);
    el.dispatchEvent(new Event('input', {{ bubbles: true }}));
    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
  }};
  set(user, u);
  set(pw, p);
  const btn = form && form.querySelector('button[type=submit],input[type=submit],button:not([type])');
  if (btn) btn.click();
  else if (form && form.requestSubmit) form.requestSubmit();
  else if (form) form.submit();
  else pw.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', bubbles: true }}));
  return '{SUBMITTED}';
}})()"#,
        lit(&fill.username),
        lit(&fill.password),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_string_literals() {
        let s = fill_script(&LoginFill {
            username: "a\"b".into(),
            password: "x');alert(1);('\u{2028}".into(),
        });
        assert!(s.contains(r#"const u = "a\"b""#));
        assert!(s.contains("p = \"x');alert(1);('\\u2028\""));
    }

    #[test]
    fn debug_hides_the_credentials() {
        let f = LoginFill {
            username: "alice".into(),
            password: "hunter22".into(),
        };
        let d = format!("{f:?}");
        assert!(!d.contains("hunter22") && !d.contains("alice"));
    }
}
