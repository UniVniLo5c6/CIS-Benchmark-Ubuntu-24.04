(() => {
  'use strict';

  const state = {
    catalog: null,
    editingId: null,
    dirty: false,
    auditSteps: [],
    remSteps: [],
  };

  const CORE_TEMPLATE_KEYS = new Set(['no_output', 'find_output_multiline', 'find_pass_custom', 'manual']);

  const OP_LABELS = {
    include: 'include (tìm chuỗi)',
    regex: 'regex (tìm mẫu)',
    exact: 'exact (khớp toàn bộ)',
    exclude: 'exclude (không chứa)',
    not_regex: 'not_regex (không khớp)',
    file_mode: 'file_mode (quyền stat)',
    numeric_range: 'numeric_range (khoảng số)',
    rc_equals: 'rc_equals (mã thoát)',
  };

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, val] of Object.entries(attrs)) {
      if (key === 'className') node.className = val;
      else if (key.startsWith('on') && typeof val === 'function') node.addEventListener(key.slice(2), val);
      else if (key === 'checked' || key === 'disabled' || key === 'selected') node[key] = Boolean(val);
      else if (val !== null && val !== undefined) node.setAttribute(key, String(val));
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function showBanner(kind, text) {
    const box = $('banner');
    box.className = `banner ${kind}`;
    box.textContent = text;
  }

  function hideBanner() {
    $('banner').className = 'banner hidden';
  }

  function showCtrlStatus(kind, badgeText, message) {
    const box = $('ctrl-status-box');
    box.className = `ctrl-status ${kind}`;
    const badge = $('ctrl-status-badge');
    badge.className = `badge ${kind === 'ok' ? 'pass' : kind === 'err' ? 'fail' : ''}`;
    badge.textContent = badgeText;
    $('ctrl-status-time').textContent = new Date().toLocaleTimeString('vi-VN');
    $('ctrl-status-msg').textContent = message;
  }

  async function withButtonBusy(buttonId, busyText, statusMessage, fn) {
    const btn = $(buttonId);
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = busyText;
    showBanner('info', statusMessage);
    try {
      await fn();
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  }

  async function api(path, options = {}) {
    const headers = options.headers || {};
    if (options.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const resp = await fetch(path, { ...options, headers });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    return data;
  }

  function defaultAuditStep() {
    return {
      code: '',
      timeout: 30,
      execution: { allowed_rc: [0, 1], allow_stderr: false, stderr_ignore_patterns: [] },
      evaluation: { mode: 'no_output', label: 'Nothing should be returned' },
      _modeCache: {},
      pass_sample: { rc: 1, stdout: '', stderr: '' },
      fail_sample: { rc: 0, stdout: 'unexpected output\n', stderr: '' },
      use_samples: true,
      hints: [],
    };
  }

  function defaultRemStep() {
    return { code: '', timeout: 120, allowed_rc: [0] };
  }

  function parseRcList(text) {
    return text
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter((s) => s !== '')
      .map((s) => Number(s))
      .filter((n) => Number.isInteger(n) && n >= 0 && n <= 255);
  }

  function toggleTypeVisibility() {
    const isManual = $('f-type').value === 'Manual';
    $('manual-criteria-wrap').classList.toggle('hidden', !isManual);
    $('remediation-section').classList.toggle('hidden', isManual);
    renderAuditSteps();
  }

  function toggleRollbackVisibility() {
    const isHigh = $('f-rem-risk').value === 'high';
    $('rollback-wrap').classList.toggle('hidden', !isHigh && !$('f-rem-rollback').value.trim());
  }

  function renderRuleFields(rule) {
    const op = rule.op;
    if (op === 'exact' || op === 'include' || op === 'exclude') {
      return el('input', {
        type: 'text',
        value: rule.value || '',
        placeholder: 'Nhập chuỗi cần tìm trong output...',
        oninput: (e) => { rule.value = e.target.value; rule.normalization = rule.normalization || 'collapse'; },
      });
    }
    if (op === 'regex' || op === 'not_regex') {
      return el('input', {
        type: 'text',
        value: rule.value || '',
        placeholder: 'Biểu thức regex (vd: ^net\\.ipv4\\.ip_forward\\s*=\\s*0$)',
        oninput: (e) => { rule.value = e.target.value; },
      });
    }
    if (op === 'rc_equals') {
      return el('input', {
        type: 'number',
        min: 0,
        max: 255,
        value: rule.value ?? 0,
        oninput: (e) => { rule.value = Number(e.target.value); },
      });
    }
    if (op === 'numeric_range') {
      return el('div', { className: 'grid-3' },
        el('input', {
          type: 'number',
          placeholder: 'Min',
          value: rule.min ?? '',
          oninput: (e) => { rule.min = e.target.value === '' ? null : Number(e.target.value); },
        }),
        el('input', {
          type: 'number',
          placeholder: 'Max',
          value: rule.max ?? '',
          oninput: (e) => { rule.max = e.target.value === '' ? null : Number(e.target.value); },
        }),
        el('input', {
          type: 'text',
          placeholder: 'Regex nhóm 1 (tùy chọn)',
          value: rule.pattern || '',
          oninput: (e) => { rule.pattern = e.target.value; },
        })
      );
    }
    if (op === 'file_mode') {
      return el('div', { className: 'grid-3' },
        el('input', {
          type: 'text',
          placeholder: 'max_mode (vd: 0644)',
          value: rule.max_mode || '0644',
          oninput: (e) => { rule.max_mode = e.target.value; },
        }),
        el('input', {
          type: 'number',
          min: 0,
          placeholder: 'UID (0)',
          value: rule.uid ?? 0,
          oninput: (e) => { rule.uid = e.target.value === '' ? null : Number(e.target.value); },
        }),
        el('input', {
          type: 'number',
          min: 0,
          placeholder: 'GID (0)',
          value: rule.gid ?? 0,
          oninput: (e) => { rule.gid = e.target.value === '' ? null : Number(e.target.value); },
        })
      );
    }
    return el('span', { className: 'hint' }, '');
  }

  function renderAuditSteps() {
    const container = $('audit-steps');
    container.innerHTML = '';
    const isManual = $('f-type').value === 'Manual';

    state.auditSteps.forEach((step, idx) => {
      const card = el('div', { className: 'step-card' });

      const head = el('div', { className: 'panel-head' },
        el('h3', {}, state.auditSteps.length > 1 ? `Audit bước ${idx + 1}` : 'Lệnh Audit'),
        el('div', { className: 'preset-row', style: 'margin:0' },
          el('button', {
            type: 'button',
            className: 'btn small secondary',
            onclick: () => suggestForStep(idx),
          }, 'Gợi ý theo Flow'),
          state.auditSteps.length > 1
            ? el('button', {
                type: 'button',
                className: 'btn small danger',
                onclick: () => { state.auditSteps.splice(idx, 1); renderAuditSteps(); },
              }, 'Xóa')
            : null
        )
      );
      card.appendChild(head);

      const codeArea = el('textarea', {
        className: 'code',
        rows: 4,
        placeholder: 'Dán lệnh hoặc script Bash kiểm tra CIS...',
        oninput: (e) => { step.code = e.target.value; },
      });
      codeArea.value = step.code || '';
      card.appendChild(el('label', {}, el('span', {}, 'Code Bash *'), codeArea));

      if (step.hints && step.hints.length) {
        card.appendChild(el('div', { className: 'hint-box' }, step.hints.join(' ')));
      }

      // 3-step Flow selector
      const evalBox = el('div', { className: 'sub-box' });
      if (isManual) {
        evalBox.appendChild(el('p', { className: 'hint' }, 'Manual luôn thu minh chứng và trả trạng thái PENDING.'));
      } else {
        const curMode = step.evaluation.mode === 'match_rules'
          ? 'find_output'
          : step.evaluation.mode === 'cis_verdict'
            ? 'find_pass'
            : step.evaluation.mode;

        const switchMode = (m) => {
          if (m === curMode) return;
          if (!step._modeCache) step._modeCache = {};
          step._modeCache[curMode] = JSON.parse(JSON.stringify(step.evaluation));
          if (step._modeCache[m]) {
            step.evaluation = JSON.parse(JSON.stringify(step._modeCache[m]));
          } else if (m === 'no_output') {
            step.evaluation = { mode: 'no_output', label: 'Nothing should be returned' };
            if (!step.execution.allowed_rc || step.execution.allowed_rc.join(',') === '0') {
              step.execution.allowed_rc = [0, 1];
            }
          } else if (m === 'find_output') {
            step.evaluation = {
              mode: 'find_output',
              combinator: 'all',
              rules: [{ op: 'include', value: '', normalization: 'collapse' }],
            };
          } else if (m === 'find_pass') {
            step.evaluation = {
              mode: 'find_pass',
              match_style: 'auto',
              pass_marker: 'PASS',
              fail_marker: 'FAIL',
              conflict_policy: 'fail_wins',
              missing_policy: 'error',
            };
            if (!step.execution.allowed_rc || step.execution.allowed_rc.join(',') === '0') {
              step.execution.allowed_rc = [0, 1];
            }
          }
          renderAuditSteps();
        };

        evalBox.appendChild(el('div', { className: 'flow-bar' },
          el('button', {
            type: 'button',
            className: `flow-step ${curMode === 'no_output' ? 'active' : ''}`,
            onclick: () => switchMode('no_output'),
          }, '1. No ... should be returned'),
          el('span', { className: 'flow-arrow' }, '→'),
          el('button', {
            type: 'button',
            className: `flow-step ${curMode === 'find_output' ? 'active' : ''}`,
            onclick: () => switchMode('find_output'),
          }, '2. Find output'),
          el('span', { className: 'flow-arrow' }, '→'),
          el('button', {
            type: 'button',
            className: `flow-step ${curMode === 'find_pass' ? 'active' : ''}`,
            onclick: () => switchMode('find_pass'),
          }, '3. Find "PASS"')
        ));

        if (curMode === 'no_output') {
          evalBox.appendChild(el('label', { style: 'margin:0' },
            el('span', {}, 'Nhãn kỳ vọng (stdout rỗng → PASS, có output → FAIL)'),
            el('input', {
              type: 'text',
              value: step.evaluation.label || 'Nothing should be returned',
              placeholder: 'Nothing should be returned',
              oninput: (e) => { step.evaluation.label = e.target.value; },
            })
          ));
        } else if (curMode === 'find_pass') {
          if (step.evaluation.mode === 'cis_verdict') {
            step.evaluation = {
              mode: 'find_pass',
              match_style: step.evaluation.style === 'marked' ? 'cis_marked' : 'auto',
              pass_marker: 'PASS',
              fail_marker: 'FAIL',
              conflict_policy: 'fail_wins',
              missing_policy: 'error',
            };
          }
          const styleSel = el('select', {
            onchange: (e) => { step.evaluation.match_style = e.target.value; renderAuditSteps(); },
          },
            el('option', { value: 'auto', selected: (step.evaluation.match_style || 'auto') === 'auto' }, 'Tự động (** PASS **, [PASS], PASS, Status: PASS)'),
            el('option', { value: 'cis_marked', selected: step.evaluation.match_style === 'cis_marked' }, 'Chỉ chuẩn CIS PDF (** PASS ** / ** FAIL **)'),
            el('option', { value: 'custom_text', selected: step.evaluation.match_style === 'custom_text' }, 'Tự nhập chuỗi PASS / FAIL')
          );
          const failWinsCb = el('input', {
            type: 'checkbox',
            checked: (step.evaluation.conflict_policy || 'fail_wins') === 'fail_wins',
            onchange: (e) => { step.evaluation.conflict_policy = e.target.checked ? 'fail_wins' : 'strict_error'; },
          });
          evalBox.appendChild(el('div', { className: 'grid-2' },
            el('label', { style: 'margin:0' }, el('span', {}, 'Kiểu nhận diện'), styleSel),
            el('label', { className: 'checkbox-inline', style: 'margin-top:1.15rem' }, failWinsCb, el('span', {}, 'Có bất kỳ FAIL nào thì FAIL'))
          ));
          if (step.evaluation.match_style === 'custom_text') {
            evalBox.appendChild(el('div', { className: 'grid-2', style: 'margin-top:0.45rem' },
              el('label', { style: 'margin:0' }, el('span', {}, 'Chuỗi PASS'), el('input', {
                type: 'text',
                value: step.evaluation.pass_marker || 'PASS',
                oninput: (e) => { step.evaluation.pass_marker = e.target.value; },
              })),
              el('label', { style: 'margin:0' }, el('span', {}, 'Chuỗi FAIL'), el('input', {
                type: 'text',
                value: step.evaluation.fail_marker || 'FAIL',
                oninput: (e) => { step.evaluation.fail_marker = e.target.value; },
              }))
            ));
          }
        } else {
          step.evaluation.mode = 'find_output';
          const rulesWrap = el('div', { className: 'stack' });
          (step.evaluation.rules || []).forEach((rule, rIdx) => {
            if (!OP_LABELS[rule.op]) rule.op = 'include';
            const opSel = el('select', {
              onchange: (e) => {
                const nextOp = e.target.value;
                step.evaluation.rules[rIdx] = nextOp === 'file_mode'
                  ? { op: 'file_mode', max_mode: '0644', uid: 0, gid: 0 }
                  : nextOp === 'rc_equals'
                    ? { op: 'rc_equals', value: 0 }
                    : nextOp === 'numeric_range'
                      ? { op: 'numeric_range', min: 1, max: 900 }
                      : { op: nextOp, value: '', normalization: 'collapse' };
                renderAuditSteps();
              },
            },
              ...Object.entries(OP_LABELS).map(([k, lbl]) =>
                el('option', { value: k, selected: rule.op === k }, lbl)
              )
            );
            rulesWrap.appendChild(el('div', { className: 'rule-row' },
              opSel,
              renderRuleFields(rule),
              step.evaluation.rules.length > 1
                ? el('button', {
                    type: 'button',
                    className: 'btn small danger',
                    onclick: () => { step.evaluation.rules.splice(rIdx, 1); renderAuditSteps(); },
                  }, '×')
                : el('span', {})
            ));
          });
          evalBox.appendChild(rulesWrap);
          evalBox.appendChild(el('div', { className: 'preset-row', style: 'margin-top:0.45rem;margin-bottom:0' },
            el('button', {
              type: 'button',
              className: 'btn small secondary',
              onclick: () => { step.evaluation.rules.push({ op: 'include', value: '', normalization: 'collapse' }); renderAuditSteps(); },
            }, '+ Thêm điều kiện tìm'),
            step.evaluation.rules.length > 1
              ? el('select', {
                  style: 'width:auto',
                  onchange: (e) => { step.evaluation.combinator = e.target.value; },
                },
                  el('option', { value: 'all', selected: (step.evaluation.combinator || 'all') === 'all' }, 'Khớp TẤT CẢ (AND)'),
                  el('option', { value: 'any', selected: step.evaluation.combinator === 'any' }, 'Khớp BẤT KỲ (OR)')
                )
              : null
          ));
        }
      }
      card.appendChild(evalBox);

      // Collapsible Execution settings (allowed_rc / timeout / allow_stderr)
      const rcSummary = (step.execution.allowed_rc || [0]).join(',');
      const adv = el('details', { className: 'adv-details' },
        el('summary', {}, `Tùy chọn thực thi: allowed_rc=[${rcSummary}], timeout=${step.timeout || 30}s${step.execution.allow_stderr ? ', allow_stderr' : ''}`),
        el('div', { className: 'adv-body' },
          el('p', { className: 'hint', style: 'margin-bottom:0.4rem' }, 'Mẹo: Script CIS có grep, dpkg-query hoặc kết thúc bằng "[ ... ] && printf" thường trả rc=1 khi chưa đạt → chọn [0,1] để ra FAIL thay vì ERROR.'),
          el('div', { className: 'preset-row' },
            ...[
              ['[0]', [0]],
              ['[0,1] (grep/dpkg/CIS)', [0, 1]],
              ['[0,1,3,4] (systemctl)', [0, 1, 3, 4]],
            ].map(([label, list]) =>
              el('button', {
                type: 'button',
                className: 'btn small secondary',
                onclick: () => { step.execution.allowed_rc = [...list]; renderAuditSteps(); },
              }, label)
            )
          ),
          el('div', { className: 'grid-3' },
            el('label', { style: 'margin:0' }, el('span', {}, 'allowed_rc'), el('input', {
              type: 'text',
              value: (step.execution.allowed_rc || [0]).join(', '),
              oninput: (e) => { step.execution.allowed_rc = parseRcList(e.target.value); },
            })),
            el('label', { style: 'margin:0' }, el('span', {}, 'Timeout (giây)'), el('input', {
              type: 'number',
              min: 1,
              max: 300,
              value: step.timeout || 30,
              oninput: (e) => { step.timeout = Number(e.target.value) || 30; },
            })),
            el('label', { className: 'checkbox-inline', style: 'margin-top:1.1rem' },
              el('input', {
                type: 'checkbox',
                checked: Boolean(step.execution.allow_stderr),
                onchange: (e) => { step.execution.allow_stderr = e.target.checked; },
              }),
              el('span', {}, 'Cho phép stderr')
            )
          )
        )
      );
      card.appendChild(adv);

      // Compact 2-sample tester
      if (!isManual) {
        const sampleBox = el('div', { className: 'sub-box' });
        sampleBox.appendChild(el('label', { className: 'checkbox-inline', style: 'margin:0' },
          el('input', {
            type: 'checkbox',
            checked: Boolean(step.use_samples),
            onchange: (e) => { step.use_samples = e.target.checked; renderAuditSteps(); },
          }),
          el('span', {}, 'Test 2 mẫu PASS / FAIL trước khi lưu')
        ));

        if (step.use_samples) {
          const buildSample = (key, title, cls) => {
            if (!step[key]) step[key] = { rc: 0, stdout: '', stderr: '' };
            const s = step[key];
            const outIn = el('textarea', {
              className: 'code',
              rows: 2,
              placeholder: 'stdout mẫu...',
              oninput: (e) => { s.stdout = e.target.value; },
            });
            outIn.value = s.stdout || '';
            return el('div', { className: `sample-card ${cls}` },
              el('div', { className: 'panel-head', style: 'margin-bottom:0.35rem' },
                el('h3', {}, title),
                el('label', { className: 'checkbox-inline', style: 'margin:0;gap:0.3rem' },
                  el('span', { className: 'hint' }, 'rc:'),
                  el('input', {
                    type: 'number',
                    min: 0,
                    max: 255,
                    style: 'width:68px;padding:0.2rem 0.35rem',
                    value: s.rc ?? 0,
                    oninput: (e) => { s.rc = Number(e.target.value); },
                  })
                )
              ),
              outIn
            );
          };
          sampleBox.appendChild(el('div', { className: 'sample-grid' },
            buildSample('pass_sample', 'Mẫu PASS', 'pass-card'),
            buildSample('fail_sample', 'Mẫu FAIL', 'fail-card')
          ));
        }
        card.appendChild(sampleBox);
      }

      container.appendChild(card);
    });
  }

  function shellSingleQuote(str) {
    return `'${String(str).replace(/'/g, "'\\''")}'`;
  }

  function buildCodeFromExample(filePath, exampleText, mode) {
    const target = filePath.trim();
    const raw = exampleText.replace(/\r\n/g, '\n').trim();
    if (!target || !target.startsWith('/')) {
      throw new Error('Nhập đường dẫn file bắt đầu bằng "/" (vd: /etc/login.defs).');
    }
    if (!raw) {
      throw new Error('Dán nội dung khối Example từ PDF CIS vào trước.');
    }
    const qFile = shellSingleQuote(target);
    const parentDir = target.includes('/') ? target.slice(0, target.lastIndexOf('/')) : '';
    const mkdirLine = parentDir && parentDir !== '/' ? `mkdir -p ${shellSingleQuote(parentDir)}\n` : '';

    if (mode === 'overwrite_file') {
      return `${mkdirLine}cat <<'EOF' > ${qFile}\n${raw}\nEOF\n`;
    }

    // update_in_place: preserve every line from CIS Example verbatim
    const lines = raw.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    const blocks = [];
    if (mkdirLine) blocks.push(mkdirLine.trimEnd());
    for (const line of lines) {
      const qLine = shellSingleQuote(line);
      const eqMatch = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
      const spMatch = !eqMatch && !line.startsWith('[') ? line.match(/^([A-Za-z0-9_.-]+)\s+(.+)$/) : null;
      const sedEsc = line.replace(/[\\/&]/g, '\\$&');
      if (eqMatch) {
        const key = eqMatch[1];
        const keyRe = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        blocks.push(
          `if grep -Psiq '^\\h*${keyRe}\\h*=' ${qFile} 2>/dev/null; then\n`
          + `  sed -ri 's/^\\s*${keyRe}\\s*=.*/${sedEsc}/' ${qFile}\n`
          + `else\n`
          + `  printf '\\n%s\\n' ${qLine} >> ${qFile}\n`
          + `fi`
        );
      } else if (spMatch) {
        const key = spMatch[1];
        const keyRe = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        blocks.push(
          `if grep -Psiq '^\\h*${keyRe}\\b' ${qFile} 2>/dev/null; then\n`
          + `  sed -ri 's/^\\s*${keyRe}\\s+.*/${sedEsc}/' ${qFile}\n`
          + `else\n`
          + `  printf '\\n%s\\n' ${qLine} >> ${qFile}\n`
          + `fi`
        );
      } else {
        blocks.push(
          `grep -Fxq ${qLine} ${qFile} 2>/dev/null || printf '%s\\n' ${qLine} >> ${qFile}`
        );
      }
    }
    return blocks.join('\n') + '\n';
  }

  function renderRemSteps() {
    const container = $('rem-steps');
    container.innerHTML = '';
    if (!$('f-rem-enabled').checked) {
      container.appendChild(el('p', { className: 'hint' }, 'Remediation đang tắt (chỉ chạy Audit).'));
      return;
    }
    state.remSteps.forEach((step, idx) => {
      const card = el('div', { className: 'step-card' });
      const head = el('div', { className: 'panel-head' },
        el('h3', {}, state.remSteps.length > 1 ? `Remediation bước ${idx + 1}` : 'Lệnh Remediation'),
        state.remSteps.length > 1
          ? el('div', { className: 'preset-row', style: 'margin:0' },
              idx > 0
                ? el('button', {
                    type: 'button',
                    className: 'btn small secondary',
                    onclick: () => {
                      [state.remSteps[idx - 1], state.remSteps[idx]] = [state.remSteps[idx], state.remSteps[idx - 1]];
                      state.dirty = true;
                      renderRemSteps();
                    },
                  }, '↑')
                : null,
              idx < state.remSteps.length - 1
                ? el('button', {
                    type: 'button',
                    className: 'btn small secondary',
                    onclick: () => {
                      [state.remSteps[idx], state.remSteps[idx + 1]] = [state.remSteps[idx + 1], state.remSteps[idx]];
                      state.dirty = true;
                      renderRemSteps();
                    },
                  }, '↓')
                : null,
              el('button', {
                type: 'button',
                className: 'btn small danger',
                onclick: () => { state.remSteps.splice(idx, 1); state.dirty = true; renderRemSteps(); },
              }, 'Xóa')
            )
          : null
      );
      const codeArea = el('textarea', {
        className: 'code',
        rows: 3,
        placeholder: 'Dán nguyên bản lệnh Bash sửa lỗi từ CIS PDF...',
        oninput: (e) => { step.code = e.target.value; },
      });
      codeArea.value = step.code || '';
      const rcList = step.allowed_rc && step.allowed_rc.length ? step.allowed_rc : [0];
      const remAdv = el('details', { className: 'adv-details' },
        el('summary', {}, `Tùy chọn thực thi: allowed_rc=[${rcList.join(',')}]`),
        el('div', { className: 'adv-body' },
          el('p', { className: 'hint', style: 'margin-bottom:0.4rem' }, 'Giữ nguyên script CIS gốc: chọn [0,1] cho vòng lặp grep/while, hoặc [0,5] cho systemctl reload khi unit chưa cài.'),
          el('div', { className: 'preset-row' },
            ...[
              ['[0]', [0]],
              ['[0,1] (grep/while CIS)', [0, 1]],
              ['[0,5] (systemctl chưa cài)', [0, 5]],
            ].map(([label, list]) =>
              el('button', {
                type: 'button',
                className: 'btn small secondary',
                onclick: () => { step.allowed_rc = [...list]; renderRemSteps(); },
              }, label)
            )
          ),
          el('label', { style: 'margin:0' }, el('span', {}, 'allowed_rc'), el('input', {
            type: 'text',
            value: rcList.join(', '),
            oninput: (e) => { step.allowed_rc = parseRcList(e.target.value); },
          }))
        )
      );
      const exFileIn = el('input', { type: 'text', placeholder: 'File cấu hình (vd: /etc/login.defs)' });
      const exModeSel = el('select', {},
        el('option', { value: 'update_in_place' }, 'Sửa/thêm trong file có sẵn (grep + sed)'),
        el('option', { value: 'overwrite_file' }, 'Tạo/ghi đè file .conf mới (cat <<EOF)')
      );
      const exArea = el('textarea', {
        className: 'code',
        rows: 2,
        placeholder: 'Dán nguyên khối Example từ PDF CIS (vd: PASS_WARN_AGE 7)...',
      });
      const exDetails = el('details', { className: 'adv-details' },
        el('summary', {}, 'Tạo lệnh từ khối Example CIS (thay nano)'),
        el('div', { className: 'adv-body stack' },
          el('div', { className: 'grid-2' },
            el('label', { style: 'margin:0' }, el('span', {}, 'Đường dẫn file'), exFileIn),
            el('label', { style: 'margin:0' }, el('span', {}, 'Cách áp dụng'), exModeSel)
          ),
          el('label', { style: 'margin:0' }, el('span', {}, 'Nội dung Example từ PDF CIS'), exArea),
          el('div', { className: 'preset-row', style: 'margin:0' },
            el('button', {
              type: 'button',
              className: 'btn small primary-outline',
              onclick: () => {
                try {
                  step.code = buildCodeFromExample(exFileIn.value, exArea.value, exModeSel.value);
                  state.dirty = true;
                  hideBanner();
                  renderRemSteps();
                } catch (err) {
                  showBanner('err', err.message);
                }
              },
            }, 'Tạo lệnh Bash từ Example')
          )
        )
      );

      card.appendChild(head);
      card.appendChild(codeArea);
      card.appendChild(exDetails);
      card.appendChild(remAdv);
      container.appendChild(card);
    });
  }

  async function suggestForStep(idx) {
    const step = state.auditSteps[idx];
    try {
      const res = await api('/api/suggest-audit', {
        method: 'POST',
        body: JSON.stringify({ code: step.code || '' }),
      });
      step.hints = res.hints || [];
      if (res.suggested_allowed_rc) step.execution.allowed_rc = res.suggested_allowed_rc;
      if (res.suggested_evaluation && res.suggested_evaluation.mode !== 'exit_contract') {
        step.evaluation = JSON.parse(JSON.stringify(res.suggested_evaluation));
      }
      renderAuditSteps();
    } catch (err) {
      showBanner('err', err.message);
    }
  }

  function collectPayload() {
    const isManual = $('f-type').value === 'Manual';
    const audit = state.auditSteps.map((s) => {
      const out = {
        code: s.code,
        timeout: Number(s.timeout) || 30,
        execution: {
          allowed_rc: s.execution.allowed_rc && s.execution.allowed_rc.length ? s.execution.allowed_rc : [0],
          allow_stderr: Boolean(s.execution.allow_stderr),
          stderr_ignore_patterns: s.execution.stderr_ignore_patterns || [],
        },
        evaluation: isManual ? { mode: 'evidence' } : s.evaluation,
      };
      if (!isManual && s.use_samples) {
        out.pass_sample = s.pass_sample;
        out.fail_sample = s.fail_sample;
      }
      return out;
    });
    const remediation = isManual
      ? { enabled: false, risk: 'low', requires_approval: false, rollback_notes: '', steps: [] }
      : {
          enabled: $('f-rem-enabled').checked,
          risk: $('f-rem-risk').value,
          requires_approval: $('f-rem-approval').checked,
          rollback_notes: $('f-rem-rollback').value.trim(),
          steps: $('f-rem-enabled').checked
            ? state.remSteps.map((s) => ({
                code: s.code,
                timeout: Number(s.timeout) || 120,
                allowed_rc: s.allowed_rc && s.allowed_rc.length ? s.allowed_rc : [0],
              }))
            : [],
        };
    return {
      id: $('f-id').value.trim(),
      member: $('f-member').value,
      type: $('f-type').value,
      title: $('f-title').value.trim(),
      description: '',
      profiles: ['Level 1 - Server'],
      manual_criteria: $('f-manual-criteria').value.trim(),
      audit,
      remediation,
      overwrite: $('f-overwrite').checked,
    };
  }

  function switchMainTab(tab) {
    const isGuide = tab === 'guide';
    $('tab-editor').classList.toggle('active', !isGuide);
    $('tab-editor').setAttribute('aria-selected', String(!isGuide));
    $('tab-guide').classList.toggle('active', isGuide);
    $('tab-guide').setAttribute('aria-selected', String(isGuide));
    $('control-form').classList.toggle('hidden', isGuide);
    $('guide-view').classList.toggle('hidden', !isGuide);
  }

  function loadDraftIntoForm(draft, isExisting = false) {
    switchMainTab('editor');
    hideBanner();
    $('preview-box').classList.add('hidden');
    state.editingId = isExisting ? draft.id : null;
    state.dirty = false;
    $('f-id').value = draft.id || '';
    $('f-member').value = draft.member || 'member1';
    $('f-type').value = draft.type || 'Automated';
    $('f-title').value = draft.title || '';
    $('f-manual-criteria').value = draft.manual_criteria || '';

    state.auditSteps = (draft.audit && draft.audit.length ? draft.audit : [defaultAuditStep()]).map((s) => ({
      code: s.code || '',
      timeout: s.timeout || 30,
      execution: JSON.parse(JSON.stringify(s.execution || { allowed_rc: [0, 1], allow_stderr: false, stderr_ignore_patterns: [] })),
      evaluation: JSON.parse(JSON.stringify(s.evaluation || { mode: 'no_output', label: 'Nothing should be returned' })),
      pass_sample: s.pass_sample ? { ...s.pass_sample } : { rc: 0, stdout: '', stderr: '' },
      fail_sample: s.fail_sample ? { ...s.fail_sample } : { rc: 0, stdout: '', stderr: '' },
      use_samples: Boolean(s.pass_sample || s.fail_sample),
      hints: [],
    }));

    const rem = draft.remediation || { enabled: true, risk: 'low', requires_approval: false, rollback_notes: '', steps: [] };
    $('f-rem-enabled').checked = Boolean(rem.enabled);
    $('f-rem-risk').value = rem.risk === 'high' ? 'high' : 'low';
    $('f-rem-approval').checked = Boolean(rem.requires_approval);
    $('f-rem-rollback').value = rem.rollback_notes || '';
    state.remSteps = (rem.steps && rem.steps.length ? rem.steps : [defaultRemStep()]).map((s) => ({
      code: s.code || '',
      timeout: s.timeout || 120,
      allowed_rc: Array.isArray(s.allowed_rc) && s.allowed_rc.length ? [...s.allowed_rc] : [0],
    }));

    $('f-overwrite').checked = isExisting;
    $('btn-delete').classList.toggle('hidden', !isExisting);
    toggleRollbackVisibility();
    toggleTypeVisibility();
    renderRemSteps();
  }

  function renderPreview(res) {
    const box = $('preview-box');
    box.innerHTML = '';
    box.classList.remove('hidden');

    box.appendChild(el('div', {},
      el('strong', {}, `${res.id} (${res.type}): `),
      el('span', {}, res.expected_summary)
    ));

    for (const w of res.warnings || []) {
      box.appendChild(el('div', { className: 'banner warn', style: 'margin-top:0.45rem' }, `Cảnh báo: ${w}`));
    }

    for (const step of res.audit || []) {
      const sBox = el('div', { className: 'sub-box' },
        el('strong', {}, `Audit bước ${step.step}: `),
        el('span', {}, step.expected)
      );
      for (const [key, sample] of Object.entries(step.samples || {})) {
        const label = key === 'pass_sample' ? 'Mẫu PASS' : 'Mẫu FAIL';
        const detail = sample.detail
          ? sample.detail
          : (sample.rule_results || []).map((r) => `${r.op}: ${r.detail}`).join(' | ');
        sBox.appendChild(el('div', { style: 'margin-top:0.3rem' },
          el('span', { className: `badge ${sample.ok ? 'pass' : 'fail'}` }, `${label} → ${sample.verdict}`),
          ' ',
          el('span', { className: 'hint' }, detail)
        ));
      }
      box.appendChild(sBox);
    }

    if (res.sample_errors && res.sample_errors.length) {
      box.appendChild(el('div', { className: 'banner err', style: 'margin-top:0.45rem' },
        'Chưa khớp mẫu:\n- ' + res.sample_errors.join('\n- ')
      ));
    } else {
      box.appendChild(el('div', { className: 'banner ok', style: 'margin-top:0.45rem' },
        `Hợp lệ và sẵn sàng lưu (${res.remediation_steps} bước Remediation).`
      ));
    }
  }

  function renderCatalog() {
    const c = state.catalog;
    if (!c) return;

    $('custom-count').textContent = String((c.custom || []).length);
    const customBox = $('custom-list');
    customBox.innerHTML = '';
    if (!c.custom || !c.custom.length) {
      customBox.appendChild(el('p', { className: 'hint' }, 'Chưa có chỉ tiêu custom nào.'));
    } else {
      for (const item of c.custom) {
        customBox.appendChild(el('button', {
          type: 'button',
          className: 'catalog-item clickable',
          onclick: async () => {
            try {
              const full = await api(`/api/controls/${item.id}`);
              loadDraftIntoForm(full, true);
              showBanner('ok', `Đã mở chỉ tiêu ${item.id}.`);
            } catch (err) {
              showBanner('err', err.message);
            }
          },
        },
          el('strong', {}, `${item.id} — ${item.title}`),
          el('span', { className: 'meta' }, `${item.member} · ${item.type} · risk=${item.risk}`)
        ));
      }
    }

    const tplBox = $('template-list');
    tplBox.innerHTML = '';
    for (const tpl of (c.templates || []).filter((t) => CORE_TEMPLATE_KEYS.has(t.key))) {
      tplBox.appendChild(el('button', {
        type: 'button',
        className: 'catalog-item clickable',
        onclick: () => loadDraftIntoForm(tpl.draft, false),
      },
        el('strong', {}, tpl.label),
        el('span', { className: 'meta' }, `ID mẫu: ${tpl.draft.id}`)
      ));
    }

    $('builtin-count').textContent = String((c.builtin || []).length);
    const builtinBox = $('builtin-list');
    builtinBox.innerHTML = '';
    for (const item of c.builtin || []) {
      builtinBox.appendChild(el('div', { className: 'catalog-item' },
        el('strong', {}, `${item.id} — ${item.title}`),
        el('span', { className: 'meta' }, `${item.member} · ${item.type}`)
      ));
    }
  }

  async function refreshCatalog() {
    state.catalog = await api('/api/controls');
    renderCatalog();
  }

  async function init() {
    $('tab-editor').addEventListener('click', () => switchMainTab('editor'));
    $('tab-guide').addEventListener('click', () => switchMainTab('guide'));
    $('control-form').addEventListener('input', () => { state.dirty = true; });
    $('control-form').addEventListener('change', () => { state.dirty = true; });
    $('f-type').addEventListener('change', toggleTypeVisibility);
    $('f-rem-enabled').addEventListener('change', renderRemSteps);
    $('f-rem-risk').addEventListener('change', (e) => {
      if (e.target.value === 'high') $('f-rem-approval').checked = true;
      toggleRollbackVisibility();
    });
    $('btn-new').addEventListener('click', () => {
      loadDraftIntoForm({
        id: '',
        member: 'member1',
        type: 'Automated',
        title: '',
        audit: [defaultAuditStep()],
        remediation: { enabled: true, risk: 'low', requires_approval: false, rollback_notes: '', steps: [defaultRemStep()] },
      }, false);
    });
    $('btn-add-audit').addEventListener('click', () => {
      state.auditSteps.push(defaultAuditStep());
      renderAuditSteps();
    });
    $('btn-add-rem').addEventListener('click', () => {
      state.remSteps.push(defaultRemStep());
      renderRemSteps();
    });
    $('btn-preview').addEventListener('click', async () => {
      try {
        await withButtonBusy('btn-preview', 'Đang kiểm tra...', 'Đang kiểm tra cú pháp và chạy thử mẫu PASS/FAIL...', async () => {
          const res = await api('/api/preview', {
            method: 'POST',
            body: JSON.stringify(collectPayload()),
          });
          hideBanner();
          renderPreview(res);
        });
      } catch (err) {
        showBanner('err', err.message);
      }
    });
    $('control-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await withButtonBusy('btn-save', 'Đang lưu...', 'Đang kiểm tra và lưu chỉ tiêu vào repo local...', async () => {
          const res = await api('/api/control', {
            method: 'POST',
            body: JSON.stringify(collectPayload()),
          });
          let msg = res.message;
          if (res.warnings && res.warnings.length) msg += `\nCảnh báo:\n- ${res.warnings.join('\n- ')}`;
          showBanner('ok', msg);
          await refreshCatalog();
          state.editingId = res.id;
          state.dirty = false;
          $('f-overwrite').checked = true;
          $('btn-delete').classList.remove('hidden');
        });
      } catch (err) {
        showBanner('err', err.message);
      }
    });
    $('btn-delete').addEventListener('click', async () => {
      if (!state.editingId) return;
      if (!window.confirm(`Xóa chỉ tiêu custom ${state.editingId}?`)) return;
      try {
        const res = await api(`/api/controls/${state.editingId}`, { method: 'DELETE' });
        showBanner('ok', res.message);
        await refreshCatalog();
        $('btn-new').click();
      } catch (err) {
        showBanner('err', err.message);
      }
    });
    $('ctrl-status-close').addEventListener('click', () => {
      $('ctrl-status-box').classList.add('hidden');
    });
    $('btn-check-ctrl').addEventListener('click', async () => {
      const btn = $('btn-check-ctrl');
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Đang kiểm tra...';
      showCtrlStatus('info', 'ĐANG KIỂM TRA', 'Đang kiểm tra kết nối SSH tới cis-controller-v3...');
      try {
        const res = await api('/api/controller/check', { method: 'POST', body: '{}' });
        showCtrlStatus('ok', 'CONTROLLER SẴN SÀNG', res.message);
      } catch (err) {
        showCtrlStatus('err', 'LỖI KẾT NỐI CONTROLLER', err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
    $('btn-send-ctrl').addEventListener('click', async () => {
      if (state.dirty) {
        if (!window.confirm('Bạn đang có thay đổi trên form chưa bấm "Lưu chỉ tiêu". Vẫn tiếp tục gửi bản đã lưu trước đó lên Controller?')) return;
      } else if (!window.confirm('Gửi code nhánh main và toàn bộ chỉ tiêu custom lên cis-controller-v3?')) {
        return;
      }
      const btn = $('btn-send-ctrl');
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Đang gửi...';
      showCtrlStatus('info', 'ĐANG UPLOAD', 'Đang đóng gói và gửi chỉ tiêu lên cis-controller-v3 qua SSH...');
      try {
        const res = await api('/api/controller/send', { method: 'POST', body: '{}' });
        showCtrlStatus('ok', 'UPLOAD THÀNH CÔNG', res.message);
      } catch (err) {
        showCtrlStatus('err', 'UPLOAD THẤT BẠI', err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    await refreshCatalog();
    $('btn-new').click();
  }

  init().catch((err) => showBanner('err', `Không khởi tạo được giao diện: ${err.message}`));
})();
