/* Lightweight, dependency-free syntax highlighter for Auth Pole snippets. */
(function () {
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

  // Each highlighter returns segments [className|null, text]; rendering uses
  // DOM text nodes only, so snippet text is never reinterpreted as HTML.
  function highlightHttp(text) {
    const out = [];
    const add = (c, t) => { if (t) out.push([c, t]); };
    text.split('\n').forEach((line, i) => {
      if (i) add(null, '\n');
      let m = line.match(/^(GET|POST|PUT|DELETE|PATCH)(\s+)(\S+?)(\?|$)(.*)$/);
      if (m) {
        add('tok-kw', m[1]); add(null, m[2]); add('tok-fn', m[3]); add(null, m[4]);
        let last = 0, p;
        const re = /([\w-]+)=([^&\s]*)/g;
        while ((p = re.exec(m[5]))) {
          add(null, m[5].slice(last, p.index));
          add('tok-attr', p[1]); add(null, '='); add('tok-str', p[2]);
          last = p.index + p[0].length;
        }
        add(null, m[5].slice(last));
        return;
      }
      m = line.match(/^(\s*&?)([\w-]+)=(.*)$/);
      if (m) { add(null, m[1]); add('tok-attr', m[2]); add(null, '='); add('tok-str', m[3]); return; }
      m = line.match(/^(HTTP\/[\d.]+)\s+(\d+)(.*)$/);
      if (m) { add('tok-kw', m[1]); add(null, ' '); add('tok-num', m[2]); add(null, m[3]); return; }
      m = line.match(/^([A-Za-z-]+)(:\s*)(.*)$/);
      if (m) { add('tok-attr', m[1]); add(null, m[2]); add('tok-str', m[3]); return; }
      add(null, line);
    });
    return out;
  }

  const TYPE_RE = TYPES.split(' ').map((t) => t.split('.').join('[.]')).join('|');

  function highlightGeneric(text, lang) {
    const L = LANGS[lang];
    const kws = L.kw.split(' ').join('|');
    const re = new RegExp(
      `(${L.cmt})|(${L.str})|(\\b(?:${kws})\\b)|(\\b[A-Za-z_][\\w.]*(?=\\())|(\\B--?[a-zA-Z][\\w-]*)|(\\b\\d[\\d.]*\\b)|(\\$\\{?\\w+\\}?)|(\\b(?:${TYPE_RE})\\b)`,
      'gm'
    );
    const out = [];
    const add = (c, t) => { if (t) out.push([c, t]); };
    let last = 0, m;
    while ((m = re.exec(text))) {
      add(null, text.slice(last, m.index));
      let cls = null, tok = m[0];
      if (m[1]) {
        cls = 'tok-cmt';
        if (lang === 'sh' && /^\s/.test(tok)) { add(null, tok[0]); tok = tok.slice(1); }
      } else if (m[2]) {
        cls = 'tok-str';
        if (lang === 'json' && /^\s*:/.test(text.slice(m.index + tok.length))) cls = 'tok-attr';
      } else if (m[3]) cls = 'tok-kw';
      else if (m[4]) cls = lang === 'sh' ? 'tok-kw' : 'tok-fn';
      else if (m[5]) cls = lang === 'sh' ? 'tok-flag' : null;
      else if (m[6]) cls = 'tok-num';
      else if (m[7]) cls = 'tok-var';
      else if (m[8]) cls = 'tok-type';
      add(cls, tok);
      last = m.index + m[0].length;
      if (m[0].length === 0) re.lastIndex++;
    }
    add(null, text.slice(last));
    return out;
  }

  function highlightElement(el) {
    const text = el.textContent;
    const lang = el.dataset.lang || detect(text);
    const segs = lang === 'http' ? highlightHttp(text) : highlightGeneric(text, lang);
    const frag = document.createDocumentFragment();
    segs.forEach(([cls, t]) => {
      if (!cls) { frag.appendChild(document.createTextNode(t)); return; }
      const span = document.createElement('span');
      span.className = cls;
      span.textContent = t;
      frag.appendChild(span);
    });
    el.replaceChildren(frag);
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
