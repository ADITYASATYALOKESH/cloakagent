const statusEl = document.getElementById("status");
document.getElementById("grant-btn").addEventListener("click", async () => {
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    stream.getTracks().forEach((t) => t.stop());
    statusEl.textContent = "Microphone enabled! You can close this tab and use the mic button in the CloakAgent Side Panel.";
    statusEl.style.color = "#6ee7b7";
  } catch (err) {
    statusEl.textContent = `Could not enable microphone: ${err.message}. Check Chrome Site Settings.`;
    statusEl.style.color = "#fca5a5";
  }
});
