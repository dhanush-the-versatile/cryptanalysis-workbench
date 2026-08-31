/* Cryptanalysis Workbench — front end.
   Talks to the Flask/Python engine: /api/sample-text, /api/run, /api/report. */

const $  = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) => String(s).replace(/[&<>]/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;' }[c]));

let RESULTS = null;      // last pipeline run
let REPORT_MD = null;    // last generated markdown

/* ---------------- Step 1: plaintext ---------------- */
function updateCount() {
  const t = $('#plaintext').value.trim();
  const words = t ? t.split(/\s+/).length : 0;
  const letters = (t.toUpperCase().match(/[A-Z]/g) || []).length;
  const el = $('#wordcount');
  el.textContent = `${words} words · ${letters} letters`;
  el.classList.toggle('ok', words > 200);
}
$('#plaintext').addEventListener('input', updateCount);

$('#btn-sample').addEventListener('click', async () => {
  const btn = $('#btn-sample');
  btn.disabled = true; btn.innerHTML = '<span class="spin"></span>Generating…';
  try {
    const r = await fetch('/api/sample-text', { method: 'POST' });
    const d = await r.json();
    $('#plaintext').value = d.plaintext;
    updateCount();
  } finally {
    btn.disabled = false; btn.textContent = 'Generate random plaintext';
  }
});

$('#btn-clear').addEventListener('click', () => {
  $('#plaintext').value = ''; updateCount();
});

/* ---------------- Step 2: run pipeline ---------------- */
function selectedCiphers() {
  return $$('.cipher input[type=checkbox]:checked').map(cb => {
    const key = document.querySelector(`.keyin[data-for="${cb.value}"]`);
    return { name: cb.value, key: key && key.value.trim() ? key.value.trim() : null };
  });
}

$('#btn-run').addEventListener('click', async () => {
  const plaintext = $('#plaintext').value.trim();
  const specs = selectedCiphers();
  const msg = $('#runmsg');
  msg.className = 'msg';

  const words = plaintext ? plaintext.split(/\s+/).length : 0;
  if (words <= 200) {
    msg.className = 'msg error';
    msg.textContent = `Plaintext must be longer than 200 words (currently ${words}). Click “Generate random plaintext” or paste a longer text.`;
    return;
  }
  if (specs.length < 2) {
    msg.className = 'msg error';
    msg.textContent = 'Select at least two ciphers (the assignment requires two or more algorithms).';
    return;
  }

  const btn = $('#btn-run');
  btn.disabled = true; btn.innerHTML = '<span class="spin"></span>Analysing…';
  msg.className = 'msg info';
  msg.textContent = 'Encrypting, computing statistics and running automated attacks…';

  try {
    const r = await fetch('/api/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ plaintext, ciphers: specs, group_output: $('#group5').checked })
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || 'Server error');
    RESULTS = d;
    renderResults(d);
    msg.className = 'msg info';
    const broken = d.ciphertexts.filter(c => c.attack.success).length;
    msg.textContent = `Done — ${d.ciphertexts.length} ciphertexts analysed, ${broken} broken automatically.`;
    $('#step3').classList.remove('hidden');
    $('#step4').classList.remove('hidden');
    $('#step3').scrollIntoView({ behavior: 'smooth' });
  } catch (e) {
    msg.className = 'msg error';
    msg.textContent = e.message;
  } finally {
    btn.disabled = false; btn.textContent = 'Encrypt & run cryptanalysis';
  }
});

/* ---------------- Step 3: rendering ---------------- */
function renderResults(d) {
  const broken = d.ciphertexts.filter(c => c.attack.success).length;
  const ided = d.ciphertexts.filter(c => c.identified_correctly).length;
  $('#run-summary').textContent =
    `${d.word_count} words · ${d.letter_count} letters · ${ided}/${d.ciphertexts.length} correctly identified · ${broken}/${d.ciphertexts.length} broken`;

  const tabs = $('#tabs'), panels = $('#panels');
  tabs.innerHTML = ''; panels.innerHTML = '';

  d.ciphertexts.forEach((e, i) => {
    const tab = document.createElement('button');
    tab.className = 'tab' + (i === 0 ? ' active' : '');
    tab.textContent = e.label;
    tab.onclick = () => {
      $$('.tab').forEach(t => t.classList.remove('active'));
      $$('#panels > div').forEach(p => p.classList.add('hidden'));
      tab.classList.add('active');
      panels.children[i].classList.remove('hidden');
    };
    tabs.appendChild(tab);

    const panel = document.createElement('div');
    panel.className = i === 0 ? '' : 'hidden';
    panel.innerHTML = panelHTML(e, d.plaintext_analysis);
    panels.appendChild(panel);
  });
}

function metricClass(name, v) {
  if (name === 'ic')   return v >= 0.058 ? 'good' : (v <= 0.052 ? 'bad' : 'warn');
  if (name === 'chi')  return v < 200 ? 'good' : (v < 2000 ? 'warn' : 'bad');
  if (name === 'ent')  return v < 4.3 ? 'good' : 'warn';
  return '';
}

function panelHTML(e, pa) {
  const a = e.analysis, id = e.identification, atk = e.attack;
  const f = a.frequencies;

  /* frequency chart: observed vs English, both scaled to the same max */
  const maxPct = Math.max(...Object.values(f.percent), ...Object.values(f.english_percent));
  const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');
  const bars = letters.map(c => `
    <div class="bar-wrap" title="${c}: ${f.percent[c]}% observed vs ${f.english_percent[c]}% English">
      <div class="bar" style="height:${(f.percent[c] / maxPct * 100).toFixed(1)}%"></div>
      <div class="bar eng" style="height:${(f.english_percent[c] / maxPct * 100).toFixed(1)}%"></div>
    </div>`).join('');
  const axis = letters.map(c => `<span>${c}</span>`).join('');

  /* IC-by-key-length chart. Bars are baselined at the random-letter IC
     (0.0385) rather than 0, so the periodic peaks stand out clearly. */
  const kl = a.ic_by_keylength;
  const BASE = 0.0360;
  const maxIC = Math.max(...kl.map(k => k.avg_ic), 0.07);
  // The estimated period is the SMALLEST key length whose columns already look
  // like English — its multiples score just as well but are not the true key.
  const period = kl.find(k => k.avg_ic > 0.060)
              || kl.reduce((b, k) => (k.avg_ic > b.avg_ic ? k : b), kl[0]);
  const h = (v) => Math.max(2, (v - BASE) / (maxIC - BASE) * 100).toFixed(1);
  const klbars = kl.map(k => `
    <div class="klbar ${k.keylen === period.keylen ? 'peak' : ''}" title="key length ${k.keylen}: average IC ${k.avg_ic}">
      <div class="b" style="height:${h(k.avg_ic)}%"></div>
      <div class="l">${k.keylen}</div>
    </div>`).join('');
  let periodNote;
  if (period.keylen === 1 && period.avg_ic > 0.060) {
    periodNote = `The text is already English-like at length 1 (IC ${period.avg_ic}),
      so a <b>single alphabet</b> was used — this is not a polyalphabetic cipher.
      Consistent with monoalphabetic substitution or transposition.`;
  } else if (period.avg_ic > 0.060) {
    periodNote = `Estimated key period: <b>${period.keylen}</b> (average column IC
      ${period.avg_ic}). Multiples of ${period.keylen} score equally well — the
      smallest qualifying length is the true key length.`;
  } else {
    periodNote = `No key length reaches the English IC (best: ${period.keylen} at
      ${period.avg_ic}) — the statistics do not support a simple polyalphabetic
      period.`;
  }

  const hyp = id.hypotheses.map((h, i) => `
    <tr><td>${i + 1}</td><td>${esc(h.cipher)}</td>
        <td class="mono">${h.confidence}</td><td>${esc(h.evidence)}</td></tr>`).join('');

  const freqRows = letters
    .slice().sort((x, y) => f.counts[y] - f.counts[x])
    .map(c => `<tr><td class="mono">${c}</td><td class="mono">${f.counts[c]}</td>
      <td class="mono">${f.percent[c].toFixed(2)}%</td>
      <td class="mono">${f.english_percent[c].toFixed(2)}%</td></tr>`).join('');

  const kas = a.kasiski.factor_counts.length
    ? a.kasiski.factor_counts.slice(0, 6).map(x =>
        `<span class="pill">${x.factor} ×${x.count}</span>`).join(' ')
    : '<span class="hint">no repeated trigrams found</span>';

  const tri = a.trigrams.slice(0, 8).map(t =>
    `<span class="pill">${t.gram} ×${t.count}</span>`).join(' ');

  return `
    <div class="verdict ${e.identified_correctly ? 'hit' : 'miss'}">
      <span class="icon">${e.identified_correctly ? '✔' : '✖'}</span>
      <div>
        <b>Identifier verdict: ${esc(id.verdict)}</b>
        <p>Actual cipher: ${esc(e.label)} (${esc(e.family)}), key <span class="pill">${esc(e.key_used)}</span>
           — identification ${e.identified_correctly ? 'correct' : 'incorrect'}.</p>
      </div>
    </div>

    <div class="metrics">
      <div class="metric ${metricClass('ic', a.ic)}">
        <div class="label">Index of coincidence</div><div class="value">${a.ic}</div>
        <div class="ref">English 0.0667 · random 0.0385</div></div>
      <div class="metric ${metricClass('chi', a.chi_squared)}">
        <div class="label">Chi² vs English</div><div class="value">${a.chi_squared}</div>
        <div class="ref">match ≈ 25 (df)</div></div>
      <div class="metric ${metricClass('ent', a.entropy)}">
        <div class="label">Entropy (bits/letter)</div><div class="value">${a.entropy}</div>
        <div class="ref">English ≈ 4.1 · random ≈ 4.7</div></div>
      <div class="metric">
        <div class="label">Friedman key length</div><div class="value">${a.friedman_keylen}</div>
        <div class="ref">1 for mono / transposition</div></div>
      <div class="metric ${atk.success ? 'good' : 'bad'}">
        <div class="label">Recovery accuracy</div>
        <div class="value">${(atk.accuracy * 100).toFixed(1)}%</div>
        <div class="ref">key found: ${esc(atk.key)}</div></div>
    </div>

    <h3 class="sec">Ciphertext</h3>
    <div class="ct">${esc(e.ciphertext)}</div>

    <h3 class="sec">Frequency analysis — observed vs English</h3>
    <div class="chart">${bars}</div>
    <div class="axis">${axis}</div>
    <div class="legend">
      <span><i class="c1"></i>this ciphertext</span>
      <span><i class="c2"></i>standard English</span>
      <span>frequency order: <span class="pill">${f.rank.slice(0, 10)}…</span></span>
    </div>

    <div class="grid2">
      <div>
        <h3 class="sec">Average IC by assumed key length</h3>
        <div class="klchart">${klbars}</div>
        <p class="hint">${periodNote}</p>
        <h3 class="sec">Kasiski examination</h3>
        <p class="hint">${a.kasiski.total_repeats} repeated trigrams · most common distance factors:</p>
        <div>${kas}</div>
        <h3 class="sec">Most frequent trigrams</h3>
        <div>${tri}</div>
      </div>
      <div>
        <h3 class="sec">Cipher identification (NCID-style)</h3>
        <div class="tablewrap"><table>
          <thead><tr><th>#</th><th>Hypothesis</th><th>Conf.</th><th>Evidence</th></tr></thead>
          <tbody>${hyp}</tbody></table></div>
        <h3 class="sec">Automated attack — recovered plaintext</h3>
        <div class="ct">${esc(atk.plaintext_preview)}…</div>
      </div>
    </div>

    <h3 class="sec">Full letter frequency table</h3>
    <div class="tablewrap"><table>
      <thead><tr><th>Letter</th><th>Count</th><th>Ciphertext %</th><th>English %</th></tr></thead>
      <tbody>${freqRows}</tbody></table></div>
  `;
}

/* ---------------- Step 4: report ---------------- */
$('#btn-report').addEventListener('click', async () => {
  if (!RESULTS) return;
  const btn = $('#btn-report'), msg = $('#reportmsg');
  btn.disabled = true; btn.innerHTML = '<span class="spin"></span>Building…';
  msg.className = 'msg';
  try {
    const r = await fetch('/api/report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ results: RESULTS, author: $('#author').value })
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || 'Server error');
    REPORT_MD = d.markdown;
    $('#reportview').textContent = d.markdown;
    $('#reportview').classList.remove('hidden');
    $('#btn-download').disabled = false;
    $('#btn-copy').disabled = false;
    msg.className = 'msg info';
    msg.textContent = 'Report generated and saved on the server: ' + d.saved_to;
  } catch (e) {
    msg.className = 'msg error';
    msg.textContent = e.message;
  } finally {
    btn.disabled = false; btn.textContent = 'Generate report';
  }
});

$('#btn-download').addEventListener('click', () => {
  if (!REPORT_MD) return;
  const blob = new Blob([REPORT_MD], { type: 'text/markdown;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'cryptanalysis-report.md';
  a.click();
  URL.revokeObjectURL(a.href);
});

$('#btn-copy').addEventListener('click', async () => {
  if (!REPORT_MD) return;
  await navigator.clipboard.writeText(REPORT_MD);
  $('#reportmsg').className = 'msg info';
  $('#reportmsg').textContent = 'Report copied to clipboard.';
});

updateCount();
