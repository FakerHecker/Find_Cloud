document.getElementById('inspectForm').addEventListener('submit', async (event) => {
  event.preventDefault();

  const input = document.getElementById('domain');
  const status = document.getElementById('status');
  const summary = document.getElementById('summary');
  const output = document.getElementById('output');

  const domain = input.value.trim();
  if (!domain) {
    status.textContent = 'Vui lòng nhập domain';
    return;
  }

  status.textContent = `Đang tra cứu ${domain} ...`;
  summary.innerHTML = '';
  output.innerHTML = '';

  try {
    const response = await fetch(`/api/inspect?domain=${encodeURIComponent(domain)}`);
    const data = await response.json();

    if (!response.ok) {
      status.textContent = `Lỗi: ${data.error || 'Không xác định'}`;
      output.textContent = JSON.stringify(data, null, 2);
      return;
    }

    status.textContent = `Hoàn tất tra cứu cho ${data.domain}`;

    const topProvider = data.cloudHints?.providers?.[0] || null;
    const topName = topProvider?.name || 'Không rõ';
    const topConfidence = data.cloudHints?.confidence || 'low';
    const byCname = (data.cloudHints?.byCname || [])
      .map((item) => item.hostname || item)
      .join(', ') || 'Không có';

    const likelyOriginIp = data.hosting?.likelyOriginIp || 'Chưa xác định';
    const likelyOriginHint = data.hosting?.likelyOriginHint;
    const likelyOriginText = likelyOriginHint
      ? `${likelyOriginHint.ip} (${likelyOriginHint.layer}${likelyOriginHint.org ? ` | ${likelyOriginHint.org}` : ''})`
      : likelyOriginIp;

    summary.innerHTML = `
      <p><strong>Domain:</strong> ${data.domain}</p>
      <p><strong>IP quan sát được:</strong> ${(data.ips || []).join(', ') || 'Không có'}</p>
      <p><strong>Kết luận:</strong> ${data.cloudHints?.conclusion || 'Không rõ'}</p>
      <p><strong>Cloud / lớp chính:</strong> ${topName} (${topConfidence})</p>
      <p><strong>Origin IP nghi ngờ nhất:</strong> ${likelyOriginText}</p>
      <p><strong>CNAME chain:</strong> ${byCname}</p>
      <p><strong>Ghi chú:</strong> ${data.note || '-'}</p>
    `;

    const providersHtml = (data.cloudHints?.providers || [])
      .slice(0, 5)
      .map((item) => {
        const evidence = (item.evidence || [])
          .slice(0, 4)
          .map((e) => `${e.source}: ${e.hit}`)
          .join('; ');

        return `<li><strong>${item.name}</strong> — ${item.score} điểm, ${item.confidence}${evidence ? ` — ${evidence}` : ''}</li>`;
      })
      .join('');

    const hostingHtml = (data.hosting?.candidates || [])
      .slice(0, 8)
      .map((item) => `<li><strong>${item.ip}</strong> — layer=${item.layer}, score=${item.score}, status=${item.statusCode || '-'}, protocol=${item.protocol || '-'}, ASN=${item.asn || '-'}, org=${item.org || '-'}, certMatch=${item.certDomainMatch ? 'yes' : 'no'}</li>`)
      .join('');

    const ipDetailsHtml = (data.ipInsights || [])
      .map((item) => {
        const meta = item.meta || {};
        const probe = item.probe || {};
        const metaText = meta.error
          ? `Lỗi meta: ${meta.error}`
          : `${meta.city || '-'}, ${meta.region || '-'}, ${meta.country || '-'} | ${meta.org || '-'} | ASN ${meta.asn || '-'}`;
        const probeText = `probe=${probe.ok ? 'ok' : 'fail'}, layer=${probe.bestLayer || '-'}, protocol=${probe.bestProtocol || '-'}, status=${probe.bestStatus || '-'}, certMatch=${probe.certDomainMatch ? 'yes' : 'no'}, originLikely=${probe.isOriginLikely ? 'yes' : 'no'}, server=${probe.server || '-'}`;

        return `<li><strong>${item.ip}</strong>: PTR=[${(item.ptr || []).join(', ') || '-'}] ; ${metaText} ; ${probeText}</li>`;
      })
      .join('');

    const headers = data.hostSignals?.headers;
    const headerText = headers && !headers.error
      ? `<pre>${Object.entries(headers).slice(0, 12).map(([k, v]) => `${k}: ${v}`).join('\n')}</pre>`
      : `<span>${headers?.error || 'Không có headers thu thập được'}</span>`;

    output.innerHTML = `
      <strong>Top providers</strong>
      <ul>${providersHtml || '<li>Không có provider nào đủ điểm</li>'}</ul>
      <br/>
      <strong>Hosting / Origin candidates</strong>
      <ul>${hostingHtml || '<li>Chưa có candidate nào rõ ràng</li>'}</ul>
      <br/>
      <strong>IP details + deep probe</strong>
      <ul>${ipDetailsHtml || '<li>Không có dữ liệu IP</li>'}</ul>
      <br/>
      <strong>Headers mẫu</strong>
      <div>${headerText}</div>
      <br/>
      <strong>Raw JSON</strong>
      <pre>${JSON.stringify(data, null, 2)}</pre>
    `;
  } catch (err) {
    status.textContent = 'Không thể gọi API kiểm tra.';
    output.textContent = String(err);
  }
});
