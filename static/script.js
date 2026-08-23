const logsFeed = document.getElementById('logs-feed');
const alertsFeed = document.getElementById('alerts-feed');
const statusBadge = document.getElementById('ws-status');

// Helper function to append logs to the feed
function appendLogToFeed(data, prepend = true) {
    if (logsFeed.children.length === 1 && logsFeed.children[0].textContent.includes("Waiting")) {
        logsFeed.innerHTML = "";
    }
    const item = document.createElement('div');
    item.className = `feed-item ${data.severity.toLowerCase()}`;
    item.innerHTML = `
        <strong>[${data.event_type.toUpperCase()}]</strong> - IP: ${data.source_ip || 'N/A'}
        <div class="meta">Severity: ${data.severity} | Time: ${data.timestamp}</div>
    `;
    if (prepend) {
        logsFeed.prepend(item);
    } else {
        logsFeed.appendChild(item);
    }
}

// 1. Fetch recent logs from PostgreSQL on page load
fetch('/api/logs/recent')
    .then(response => response.json())
    .then(logs => {
        if (logs.length > 0) {
            logsFeed.innerHTML = "";
            // Reverse so oldest of the recent appear at the bottom, newest at top
            logs.reverse().forEach(log => appendLogToFeed(log, true));
        }
    })
    .catch(err => console.error("Failed to load historical logs:", err));

// 2. Connect to Flask SSE live stream for real-time updates
const eventSource = new EventSource('/api/stream');

eventSource.onopen = function() {
    statusBadge.textContent = "Live Connected";
    statusBadge.style.backgroundColor = "#065f46";
    statusBadge.style.color = "#34d399";
};

eventSource.onerror = function() {
    statusBadge.textContent = "Disconnected";
    statusBadge.style.backgroundColor = "#7f1d1d";
    statusBadge.style.color = "#fca5a5";
};

eventSource.onmessage = function(event) {
    const payload = JSON.parse(event.data);
    
    if (payload.event === "new_log") {
        appendLogToFeed(payload.data, true);
    } 
    else if (payload.event === "threat_alert") {
        if (alertsFeed.children.length === 1 && alertsFeed.children[0].textContent.includes("No active threats")) {
            alertsFeed.innerHTML = "";
        }
        const data = payload.data;
        const item = document.createElement('div');
        item.className = "feed-item critical";
        item.innerHTML = `
            <strong>🚨 ${data.threat_type}</strong> (Score: ${data.threat_score})
            <div>${data.description}</div>
        `;
        alertsFeed.prepend(item);
    }
};