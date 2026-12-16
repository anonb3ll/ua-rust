// Keep the messages selectable without JS, on HTTP and when clipboard access is denied.
function enableCopy() {
  if (!navigator.clipboard?.writeText) return;
  for (const button of document.querySelectorAll("[data-copy-prompt][hidden]")) {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const prompt = button.parentElement.querySelector("textarea[readonly]");
      const status = button.nextElementSibling;
      try {
        await navigator.clipboard.writeText(prompt.value);
        status.textContent = "Copied. Paste it into your AI app.";
      } catch {
        prompt.focus();
        prompt.select();
        status.textContent = "Use your device’s Copy command on the selected message.";
      }
    });
  }
}
enableCopy();
document.addEventListener("htmx:afterSwap", enableCopy);
