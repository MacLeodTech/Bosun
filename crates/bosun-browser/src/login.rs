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

/// Forms submitted on one page, at most.
pub const MAX_SUBMITS: usize = 5;

/// What [`submit_script`] answers when the page has no form left at that position.
pub const NO_FORM: &str = "no_form";

/// Page script: `made(e)`, the value typed into a field by its type and name, and `setter(e)`, the native value
/// setter that frameworks notice. The script around it declares `passwords` and `onlyPasswords`.
const MADE_JS: &str = r#"const made = e => {
    const t = (e.type || '').toLowerCase(), n = ((e.name || '') + ' ' + (e.id || '') + ' ' + (e.placeholder || '')).toLowerCase();
    if (t === 'password') return 'Bosun-Test-' + (onlyPasswords ? ++passwords : 1);
    if (t === 'email' || n.includes('mail')) return 'bosun@example.com';
    if (t === 'number' || t === 'range') return '1';
    if (t === 'tel') return '5550100';
    if (t === 'url') return 'http://example.com/';
    if (t === 'date') return '2020-01-01';
    if (t === 'datetime-local') return '2020-01-01T00:00';
    if (t === 'time') return '00:00';
    return 'bosun';
  };
  const setter = e => Object.getOwnPropertyDescriptor(
    e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype, 'value').set;"#;

/// Buttons clicked on one page, at most.
pub const MAX_CLICKS: usize = 10;

/// What [`click_script`] answers when it clicked, and when the page has no such button.
pub const CLICKED: &str = "clicked";
pub const NO_BUTTON: &str = "no_button";

/// The buttons of one page that are looked at, at most (the page decides how many it has).
pub const MAX_LISTED: usize = 200;

/// Page script, shared by [`list_buttons_script`] and [`click_script`]: the filled-in field selector, `buttons` (the
/// ones form submission does not reach: a plain button, or an element with an `onclick` that is not a link, and none
/// that looks destructive) and `identity(e)`, which is the same for the same button on another page: its tag, where
/// its form posts, its text without digits, and its attributes. Generated ids and counts differ from load to load,
/// so digits are left out of those.
const BUTTONS_JS: &str = r#"const skipped = ['hidden', 'button', 'submit', 'reset', 'file', 'image', 'checkbox', 'radio', 'password'];
  const fillable = c => Array.from(c.querySelectorAll('input,textarea')).filter(e => !skipped.includes(e.type));
  const risky = /\b(delete|remove|destroy|clear|reset|logout|log ?out|sign ?out|pay|payments?|check ?out|deposit|withdraw|transfer|purchase|donate|buy|order|send|unsubscribe|deactivate|revoke|erase|wipe|purge|terminate|shut ?down|reboot)\b/i;
  const words = e => [e.textContent, e.value, e.name, e.id, e.getAttribute('aria-label')]
    .filter(x => typeof x === 'string').join(' ')
    .replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ');
  const buttons = Array.from(document.querySelectorAll('button,input[type=button],[onclick]')).filter(e => {
    if (['A', 'AREA', 'FORM', 'BODY', 'HTML'].includes(e.tagName)) return false;
    if (e.type === 'reset' || e.type === 'image') return false;
    if (e.type === 'submit' && (e.form || e.tagName === 'INPUT')) return false;
    // Buttons of a form that script submission already presses.
    if (e.form && !e.form.hasAttribute('action') && fillable(e.form).length) return false;
    return !risky.test(words(e));
  });
  const identity = e => {
    const form = e.form || e.closest('form');
    let action = form && form.getAttribute('action');
    try { if (typeof action === 'string') action = new URL(action, document.baseURI).href.split('#')[0]; } catch (_) {}
    const attributes = Array.from(e.attributes)
      .map(a => a.name + '=' + (/^(id|for|aria-.*)$/.test(a.name) ? a.value.replace(/\d+/g, '') : a.value))
      .sort().join(' ');
    const text = (e.textContent || '').replace(/\d+/g, '').replace(/\s+/g, ' ').trim().slice(0, 100);
    return [e.tagName, action || '', text, attributes].join('|').slice(0, 2000);
  };"#;

/// The script that lists, as JSON, the identity of each button of the page that [`click_script`] can click.
pub fn list_buttons_script() -> String {
    format!(
        r#"(() => {{
  {BUTTONS_JS}
  return JSON.stringify(buttons.slice(0, {MAX_LISTED}).map(identity));
}})()"#
    )
}

/// The script that clicks the `nth` button with this identity. Dialogs are answered "no", and the empty fields of the
/// button's form are filled first (what the page put there is kept; passwords are not typed).
pub fn click_script(button: &str, nth: usize) -> String {
    let wanted = serde_json::Value::String(button.to_string());
    format!(
        r#"(() => {{
  window.alert = () => {{}};
  window.confirm = () => false;
  window.prompt = () => null;
  {BUTTONS_JS}
  const b = buttons.filter(e => identity(e) === {wanted})[{nth}];
  if (!b) return '{NO_BUTTON}';
  const onlyPasswords = false;
  let passwords = 0;
  {MADE_JS}
  if (b.form) for (const e of fillable(b.form)) {{
    if (e.value) continue;
    setter(e).call(e, made(e));
    e.dispatchEvent(new Event('input', {{ bubbles: true }}));
    e.dispatchEvent(new Event('change', {{ bubbles: true }}));
  }}
  b.click();
  return '{CLICKED}';
}})()"#
    )
}

/// The script that fills in and submits the `index`th form a script handles: a `<form>` with no `action` attribute
/// (a form with one is a classic form, which the crawl lists as it is), or, last, the page's loose inputs when they
/// sit outside any form. Values are made up from each field's type (nothing the page is keeping), set through the
/// native setter so frameworks see the input, and the submit button is clicked. Answers [`NO_FORM`] past the last.
pub fn submit_script(index: usize) -> String {
    format!(
        r#"(() => {{
  const fillable = c => Array.from(c.querySelectorAll('input,textarea,select'))
    .filter(e => !['hidden', 'button', 'submit', 'reset', 'file', 'image', 'checkbox', 'radio'].includes(e.type));
  const groups = [];
  for (const f of document.forms) if (!f.hasAttribute('action') && fillable(f).length) groups.push(f);
  const loose = Array.from(document.querySelectorAll('input,textarea')).filter(e => !e.form
    && !['hidden', 'button', 'submit', 'reset', 'file', 'image', 'checkbox', 'radio'].includes(e.type));
  if (loose.length) groups.push(document.body);
  const g = groups[{index}];
  if (!g) return '{NO_FORM}';
  // Boxes for passwords only are a change of password: two matching values would change it. A sign-up, which has a
  // name or address box too, needs them to match.
  const boxes = fillable(g).filter(e => e.type === 'password');
  const onlyPasswords = boxes.length === fillable(g).length || boxes.length > 2
    || boxes.some(e => /old|current/i.test((e.name || '') + ' ' + (e.id || '') + ' ' + (e.autocomplete || '')));
  let passwords = 0;
  {MADE_JS}
  for (const e of fillable(g)) {{
    if (e.tagName === 'SELECT') {{
      const o = Array.from(e.options).find(x => x.value);
      if (o) {{ e.value = o.value; e.dispatchEvent(new Event('change', {{ bubbles: true }})); }}
      continue;
    }}
    setter(e).call(e, made(e));
    e.dispatchEvent(new Event('input', {{ bubbles: true }}));
    e.dispatchEvent(new Event('change', {{ bubbles: true }}));
    e.dispatchEvent(new Event('blur', {{ bubbles: true }}));
  }}
  const btn = g.querySelector('button[type=submit],input[type=submit],button:not([type])');
  if (btn) btn.click();
  else if (g.requestSubmit) g.requestSubmit();
  else return '{NO_FORM}';
  return '{SUBMITTED}';
}})()"#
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
