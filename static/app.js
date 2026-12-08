const scanButton = document.getElementById('scanButton');
const scanState = document.getElementById('scanState');
const scanMessage = document.getElementById('scanMessage');
const deviceRows = document.getElementById('deviceRows');
const deviceCount = document.getElementById('deviceCount');
const localIp = document.getElementById('localIp');
const gateway = document.getElementById('gateway');
const networkRange = document.getElementById('networkRange');
const tableCount = document.getElementById('tableCount');
const searchInput = document.getElementById('deviceSearch');
const exportButton = document.getElementById('exportButton');
const modalBackdrop = document.getElementById('modalBackdrop');
const modalClose = document.getElementById('modalClose');
let currentDevices = [];
let pollHandle = null;

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}

function deviceIcon(device) {
  const type = `${device.device_type || ''} ${device.hostname || ''}`.toLowerCase();
  if (type.includes('router') || type.includes('gateway')) return '⌂';
  if (type.includes('phone') || type.includes('iphone') || type.includes('samsung') || type.includes('pixel')) return '▯';
  if (type.includes('mac') || type.includes('computer') || type.includes('laptop')) return '▣';
  if (type.includes('apple')) return '◈';
  return '⌘';
}

function setScanState(status, message) {
  scanState.className = `scan-state ${status === 'scanning' ? 'scanning' : status === 'error' ? 'error' : ''}`;
  scanMessage.textContent = message || status;
  scanButton.disabled = status === 'scanning';
  scanButton.innerHTML = status === 'scanning' ? '<span class="button-symbol">◌</span> Scanning…' : '<span class="button-symbol">↻</span> Scan network';
}

function renderDevices() {
  const query = searchInput.value.trim().toLowerCase();
  const filtered = currentDevices.filter(device => [device.ip, device.hostname, device.mac, device.manufacturer, device.device_type, device.status].join(' ').toLowerCase().includes(query));
  deviceRows.replaceChildren();

  if (!filtered.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'empty-cell';
    td.innerHTML = currentDevices.length ? '<div class="empty-icon">⌕</div><strong>No matching devices</strong><span>Try another search term.</span>' : '<div class="empty-icon">⌘</div><strong>No scan results yet</strong><span>Press “Scan network” to discover devices on your private network.</span>';
    tr.appendChild(td);
    deviceRows.appendChild(tr);
  } else {
    for (const device of filtered) {
      const tr = document.createElement('tr');
      const name = device.hostname && device.hostname !== 'Unknown' ? device.hostname : (device.device_type || 'Unknown device');
      const statusClass = ['Local computer', 'Default gateway', 'Ping response'].includes(device.status) ? '' : ' neutral';
      tr.innerHTML = `
        <td><div class="device-name"><span class="device-avatar">${deviceIcon(device)}</span><span><strong>${escapeHtml(name)}</strong><small>${escapeHtml(device.device_type || 'Unclassified')}</small></span></div></td>
        <td class="mono">${escapeHtml(device.ip)}</td>
        <td class="vendor">${escapeHtml(device.manufacturer || 'Unknown')}</td>
        <td class="mono">${escapeHtml(device.mac || 'Unavailable')}</td>
        <td><span class="status-badge${statusClass}">${escapeHtml(device.status || 'Discovered')}</span></td>
        <td><button class="details-button" data-ip="${escapeHtml(device.ip)}">Inspect</button></td>`;
      deviceRows.appendChild(tr);
    }
  }
  tableCount.textContent = `${filtered.length} of ${currentDevices.length} discovered device(s)`;
  exportButton.disabled = currentDevices.length === 0;
}

function updateDashboard(data) {
  currentDevices = Array.isArray(data.devices) ? data.devices : currentDevices;
  deviceCount.textContent = data.status === 'idle' && !currentDevices.length ? '—' : currentDevices.length;
  localIp.textContent = data.local_ip || 'Not detected';
  gateway.textContent = data.gateway || 'Not detected';
  networkRange.textContent = data.network || 'Not detected';
  setScanState(data.status || 'idle', data.message || 'Waiting for scan');
  renderDevices();

  const activityTitle = document.getElementById('activityTitle');
  const activityDetail = document.getElementById('activityDetail');
  const lastScan = document.getElementById('lastScan');
  if (data.status === 'scanning') {
    activityTitle.textContent = 'Network discovery in progress';
    activityDetail.textContent = data.message;
  } else if (data.status === 'complete') {
    activityTitle.textContent = 'Discovery completed';
    activityDetail.textContent = data.message;
  } else if (data.status === 'error') {
    activityTitle.textContent = 'Scan could not complete';
    activityDetail.textContent = data.message;
  }
  lastScan.textContent = data.last_scan ? `Last scan: ${new Date(data.last_scan).toLocaleString()}` : 'No completed scan yet';
}

async function fetchStatus() {
  try {
    const response = await fetch('/api/status');
    const data = await response.json();
    updateDashboard(data);
    if (data.status !== 'scanning' && pollHandle) {
      clearInterval(pollHandle);
      pollHandle = null;
    }
  } catch (error) {
    setScanState('error', 'Could not reach the local dashboard server.');
  }
}

async function startScan() {
  scanButton.disabled = true;
  setScanState('scanning', 'Starting scan…');
  try {
    const response = await fetch('/api/scan', {method: 'POST'});
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || 'Could not start scan.');
    await fetchStatus();
    if (!pollHandle) pollHandle = setInterval(fetchStatus, 1500);
  } catch (error) {
    setScanState('error', error.message);
  }
}

function exportCsv() {
  if (!currentDevices.length) return;
  const columns = ['ip', 'hostname', 'manufacturer', 'device_type', 'mac', 'status'];
  const lines = [columns.join(',')];
  for (const device of currentDevices) {
    lines.push(columns.map(key => `"${String(device[key] ?? '').replace(/"/g, '""')}"`).join(','));
  }
  const blob = new Blob([lines.join('\n')], {type: 'text/csv;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'cybershield-devices.csv';
  link.click();
  URL.revokeObjectURL(url);
}

async function inspectDevice(ip) {
  modalBackdrop.classList.remove('hidden');
  document.getElementById('modalTitle').textContent = 'Device details';
  document.getElementById('modalIp').textContent = ip;
  const device = currentDevices.find(item => item.ip === ip) || {};
  document.getElementById('modalSummary').innerHTML = [
    ['Hostname', device.hostname], ['Manufacturer', device.manufacturer],
    ['Device type', device.device_type], ['MAC address', device.mac],
    ['Discovery', device.status]
  ].map(([label, value]) => `<div class="detail-tile"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value || 'Unknown')}</strong></div>`).join('');
  const portResults = document.getElementById('portResults');
  portResults.innerHTML = '<div class="loading-text">Checking a limited set of common TCP ports…</div>';
  try {
    const response = await fetch('/api/analyze', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ip})
    });
    const data = await response.json();
    if (!response.ok || !data.ok) throw new Error(data.message || 'Analysis failed.');
    const ports = data.result.open_ports || [];
    portResults.innerHTML = ports.length
      ? ports.map(item => `<div class="port-row"><span>${item.port}/tcp · ${escapeHtml(item.service)}</span><strong class="port-open">OPEN</strong></div>`).join('')
      : '<div class="port-empty">No tested common TCP ports responded. A firewall may filter connection attempts.</div>';
  } catch (error) {
    portResults.innerHTML = `<div class="port-empty">${escapeHtml(error.message)}</div>`;
  }
}

scanButton.addEventListener('click', startScan);
searchInput.addEventListener('input', renderDevices);
exportButton.addEventListener('click', exportCsv);
deviceRows.addEventListener('click', event => {
  const button = event.target.closest('button[data-ip]');
  if (button) inspectDevice(button.dataset.ip);
});
modalClose.addEventListener('click', () => modalBackdrop.classList.add('hidden'));
modalBackdrop.addEventListener('click', event => {
  if (event.target === modalBackdrop) modalBackdrop.classList.add('hidden');
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape') modalBackdrop.classList.add('hidden');
});

fetchStatus();
