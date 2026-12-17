// Keeps the JMS idle timer from logging you out while the JT Tools dashboard is open.
setInterval(async () => {
  try {
    const r = await chrome.runtime.sendMessage({ op: 'dashOpen' });
    if (r && r.open) {
      const x = 200 + Math.floor(Math.random() * 60), y = 200 + Math.floor(Math.random() * 60);
      document.dispatchEvent(new MouseEvent('mousemove', { clientX: x, clientY: y, bubbles: true }));
    }
  } catch (e) {}
}, 4 * 60 * 1000);
