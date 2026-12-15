(() => {
  const selector = '#rows,main > section:not(#home),#matches,#zapDialogBody,.selectMenu';
  const layers = new Map();
  let pending = false;
  function refresh() {
    pending = false;
    for (const [region, layer] of layers) {
      if (!region.isConnected) { layer.remove(); layers.delete(region); }
    }
    for (const region of document.querySelectorAll(selector)) {
      const remaining = region.scrollHeight - region.clientHeight;
      if (remaining <= 1 || !region.getClientRects().length) {
        const layer = layers.get(region);
        if (layer && !layer.hidden) layer.hidden = true;
        continue;
      }
      let layer = layers.get(region);
      if (!layer) {
        layer = document.createElement('div');
        layer.className = 'scrollEdges';
        layer.setAttribute('aria-hidden', 'true');
        layer.append(document.createElement('i'), document.createElement('i'));
        (region.closest('dialog') || document.body).append(layer);
        if (region.classList.contains('selectMenu')) layer.classList.add('selectEdges');
        layers.set(region, layer);
        sizes.observe(region);
      }
      const rect = region.getBoundingClientRect();
      if (layer.hidden) layer.hidden = false;
      layer.style.left = rect.left + region.clientLeft + 'px';
      layer.style.top = rect.top + region.clientTop + 'px';
      layer.style.width = region.clientWidth + 'px';
      layer.style.height = region.clientHeight + 'px';
      layer.style.setProperty('--top-edge', Math.min(1, Math.max(0, region.scrollTop) / 24));
      layer.style.setProperty('--bottom-edge', Math.min(1, Math.max(0, remaining - region.scrollTop) / 24));
    }
  }
  function schedule() {
    if (!pending) { pending = true; requestAnimationFrame(refresh); }
  }
  const sizes = new ResizeObserver(schedule);
  sizes.observe(document.body);
  window.addEventListener('resize', schedule);
  document.addEventListener('scroll', schedule, {capture: true, passive: true});
  new MutationObserver(schedule).observe(document.body, {
    subtree: true, childList: true, characterData: true, attributes: true,
    attributeFilter: ['class', 'open', 'hidden']
  });
  schedule();
})();
