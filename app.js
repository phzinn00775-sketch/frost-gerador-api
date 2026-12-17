// Endereço público da API criada no Render.
const API_BASE = "https://frost-gerador-api.onrender.com";
const VALIDATE_ENDPOINT = `${API_BASE}/auth/validate`;

const form = document.getElementById("key-form");
const input = document.getElementById("key-input");
const button = document.getElementById("submit-button");
const result = document.getElementById("result");

document.getElementById("year").textContent = new Date().getFullYear();

function showResult(message, type = "") {
  result.textContent = message;
  result.className = `result ${type}`.trim();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const key = input.value.trim();

  if (!key) {
    showResult("Digite sua key para continuar.", "error");
    return;
  }

  button.disabled = true;
  button.querySelector("span").textContent = "VALIDANDO...";
  showResult("Conectando ao servidor. Na primeira tentativa pode demorar um pouco...");

  try {
    const response = await fetch(VALIDATE_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key })
    });

    let data = {};
    try { data = await response.json(); } catch (_) {}

    // A API precisa retornar um indicador booleano de validade.
    const valid = data.valid === true || data.ok === true || data.success === true;

    if (response.ok && valid) {
      showResult("KEY VALIDADA! Acesso autorizado.", "success");
    } else if (response.status === 401 || response.status === 403 || data.valid === false) {
      showResult("KEY INVÁLIDA, EXPIRADA OU REVOGADA.", "error");
    } else {
      const message = data.message || data.error || "Não foi possível confirmar a key. Verifique a configuração da API.";
      showResult(String(message), "error");
    }
  } catch (error) {
    showResult("Não foi possível conectar à API. Confira sua internet e tente novamente.", "error");
  } finally {
    button.disabled = false;
    button.querySelector("span").textContent = "VALIDAR ACESSO";
  }
});
