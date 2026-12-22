import { NATIVE_OVERFLOW_TYPE } from "./protocol.ts";

// Inline WebViews take scroll gestures only when their page overflows.
let lastX;
let lastY;
function report() {
  const { documentElement, body } = document;
  const x = Math.max(documentElement.scrollWidth, body?.scrollWidth ?? 0) > window.innerWidth + 1;
  const y =
    Math.max(documentElement.scrollHeight, body?.scrollHeight ?? 0) > window.innerHeight + 1;
  if (lastX === x && lastY === y) return;
  lastX = x;
  lastY = y;
  // oxlint-disable-next-line unicorn/require-post-message-target-origin -- React Native accepts one serialized message.
  window.ReactNativeWebView.postMessage(JSON.stringify({ type: NATIVE_OVERFLOW_TYPE, x, y }));
}
report();
if (window.ResizeObserver) {
  const observer = new ResizeObserver(report);
  observer.observe(document.documentElement);
  if (document.body) observer.observe(document.body);
}
window.addEventListener("resize", report);
