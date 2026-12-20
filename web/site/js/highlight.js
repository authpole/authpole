/* Lightweight, dependency-free syntax highlighter for Auth Pole snippets. */
(function () {
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  const KW = {
    go: 'package import func return type struct interface var const if else for range switch case default defer go chan map nil true false err select break continue',
    js: 'const let var function return if else for of in await async import from export new throw try catch true false null undefined typeof',
    sh: 'export if then fi else for do done while in curl go docker make cd echo',
  };
  const TYPES = 'string int int64 bool byte error any context.Context http.Handler http.Request time.Duration';

  const LANGS = {
    go: { cmt: '\\/\\/[^\\n]*|\\/\\*[\\s\\S]*?\\*\\/', str: '"(?:\\\\.|[^"\\\\\\n])*"|`[^`]*`', kw: KW.go },
    js: { cmt: '\\/\\/[^\\n]*|\\/\\*[\\s\\S]*?\\*\\/', str: '"(?:\\\\.|[^"\\\\\\n])*"|\'(?:\\\\.|[^\'\\\\\\n])*\'|`[^`]*`', kw: KW.js },
    sh: { cmt: '(?:^|\\s)#[^\\n]*', str: '"(?:\\\\.|[^"\\\\])*"|\'[^\']*\'', kw: KW.sh },
    json: { cmt: '(?!)', str: '"(?:\\\\.|[^"\\\\\\n])*"', kw: 'true false null' },
  };

  function detect(text) {
    const t = text.trim();
    if (/^(GET|POST|PUT|DELETE|HTTP\/)/.test(t)) return 'http';
    if (/^[{[]/.test(t)) return 'json';
    if (/^package\s|:=|\bfunc\s|^type\s+\w+\s+(struct|interface)/m.test(t)) return 'go';
    if (/^\s*(\/\/|const |import |await )/m.test(t) && !/^\s*(curl|go |\.\/)/m.test(t)) return 'js';
    return 'sh';
  }

  function highlightHttp(text) {
    return text.split('\n').map((line) => {
      let m = line.match(/^(GET|POST|PUT|DELETE|PATCH)(\s+)(\S+?)(\?|$)(.*)$/);
      if (m) {
        const params = m[5].replace(/([\w-]+)=([^&\s]*)/g, '<span class="tok-attr">$1</span>=<span class="tok-str">$2</span>');
        return `<span class="tok-kw">${m[1]}</span>${m[2]}<span class="tok-fn">${esc(m[3])}</span>${m[4]}${esc(m[5]) === m[5] ? params : esc(m[5])}`;
      }
      m = line.match(/^(\s*&?)([\w-]+)=(.*)$/);
      if (m) return `${m[1]}<span class="tok-attr">${esc(m[2])}</span>=<span class="tok-str">${esc(m[3])}</span>`;
      m = line.match(/^(HTTP\/[\d.]+)\s+(\d+)(.*)$/);
      if (m) return `<span class="tok-kw">${m[1]}</span> <span class="tok-num">${m[2]}</span>${esc(m[3])}`;
      m = line.match(/^([A-Za-z-]+)(:\s*)(.*)$/);
      if (m) return `<span class="tok-attr">${m[1]}</span>${m[2]}<span class="tok-str">${esc(m[3])}</span>`;
      return esc(line);
    }).join('\n');
  }

  function highlightGeneric(text, lang) {
    const L = LANGS[lang];
    const kws = L.kw.split(' ').join('|');
    const re = new RegExp(
      `(${L.cmt})|(${L.str})|(\\b(?:${kws})\\b)|(\\b[A-Za-z_][\\w.]*(?=\\())|(\\B--?[a-zA-Z][\\w-]*)|(\\b\\d[\\d.]*\\b)|(\\$\\{?\\w+\\}?)|(\\b(?:${TYPES.split(' ').join('|').replace(/\./g, '\\.')})\\b)`,
      'gm'
    );
    let out = '', last = 0, m;
    while ((m = re.exec(text))) {
      out += esc(text.slice(last, m.index));
      let cls, tok = m[0];
      if (m[1]) {
        cls = 'tok-cmt';
        if (lang === 'sh' && /^\s/.test(tok)) { out += tok.match(/^\s/)[0]; tok = tok.slice(1); }
      } else if (m[2]) {
        cls = 'tok-str';
        if (lang === 'json' && /^\s*:/.test(text.slice(m.index + tok.length))) cls = 'tok-attr';
      } else if (m[3]) cls = 'tok-kw';
      else if (m[4]) cls = lang === 'sh' ? 'tok-kw' : 'tok-fn';
      else if (m[5]) cls = lang === 'sh' ? 'tok-flag' : null;
      else if (m[6]) cls = 'tok-num';
      else if (m[7]) cls = 'tok-var';
      else if (m[8]) cls = 'tok-type';
      out += cls ? `<span class="${cls}">${esc(tok)}</span>` : esc(tok);
      last = m.index + m[0].length;
      if (m[0].length === 0) re.lastIndex++;
    }
    return out + esc(text.slice(last));
  }

  function highlightElement(el) {
    const text = el.textContent;
    const lang = el.dataset.lang || detect(text);
    el.innerHTML = lang === 'http' ? highlightHttp(text) : highlightGeneric(text, lang);
    el.classList.add('hl');
    el.dataset.lang = lang;
  }

  function highlightAll() {
    document.querySelectorAll('pre.doc-code, pre.flow-code, pre.artifact-code, pre.workbench-code').forEach(highlightElement);
  }

  window.apHighlight = highlightElement;
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', highlightAll);
  else highlightAll();
})();
