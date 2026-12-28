const API_BASE = "https://frost-gerador-api.onrender.com";

const $ = (id) => document.getElementById(id);

let token = localStorage.getItem("equip_token") || "";
let role = localStorage.getItem("equip_role") || "";
let username = localStorage.getItem("equip_username") || "";

$("year").textContent = new Date().getFullYear();

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {})
  };

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(data.error || "Erro ao comunicar com o servidor.");
    error.code = data.code;
    error.data = data;
    throw error;
  }

  return data;
}

function show(id, visible) {
  $(id).hidden = !visible;
}

function message(id, text, type = "") {
  const element = $(id);
  element.textContent = text;
  element.className = `result ${type}`.trim();
}


// JANELAS PERSONALIZADAS DO SITE (sem alert/prompt nativo do navegador)
function appModal({ title = "EQUIP GENERATION", description = "", fields = [], confirmText = "CONFIRMAR", cancelText = "CANCELAR", showCancel = true, danger = false }) {
  return new Promise(resolve => {
    const root = $("app-modal");
    const form = $("app-modal-form");
    $("app-modal-title").textContent = title;
    $("app-modal-description").textContent = description;
    const fieldsBox = $("app-modal-fields");
    fieldsBox.innerHTML = fields.map((field, index) => `
      <label for="app-modal-field-${index}">${escapeHTML(field.label)}</label>
      <input id="app-modal-field-${index}" name="${escapeHTML(field.name)}" type="${field.type || "text"}" value="${escapeHTML(field.value ?? "")}" placeholder="${escapeHTML(field.placeholder || "")}" ${field.min !== undefined ? `min="${field.min}"` : ""} ${field.max !== undefined ? `max="${field.max}"` : ""} ${field.required ? "required" : ""}>
    `).join("");
    const ok = $("app-modal-confirm");
    const cancel = $("app-modal-cancel");
    ok.textContent = confirmText;
    ok.classList.toggle("danger-button", danger);
    cancel.textContent = cancelText;
    cancel.hidden = !showCancel;
    root.hidden = false;
    document.body.classList.add("modal-open");
    const finish = value => {
      root.hidden = true; document.body.classList.remove("modal-open");
      form.removeEventListener("submit", submit); cancel.removeEventListener("click", cancelClick);
      document.removeEventListener("keydown", escape); resolve(value);
    };
    const submit = event => { event.preventDefault(); finish(Object.fromEntries(new FormData(form).entries())); };
    const cancelClick = () => finish(null);
    const escape = event => { if (event.key === "Escape") finish(null); };
    form.addEventListener("submit", submit); cancel.addEventListener("click", cancelClick);
    document.addEventListener("keydown", escape);
    const first = fieldsBox.querySelector("input"); if (first) first.focus(); else ok.focus();
  });
}
async function appAlert(text, title = "AVISO") {
  await appModal({ title, description: String(text), confirmText: "ENTENDI", showCancel: false });
}
async function appConfirm(text, title = "CONFIRMAR AÇÃO") {
  return (await appModal({ title, description: String(text), confirmText: "CONFIRMAR", cancelText: "CANCELAR" })) !== null;
}

function logout() {
  localStorage.removeItem("equip_token");
  localStorage.removeItem("equip_role");
  localStorage.removeItem("equip_username");

  token = "";
  role = "";
  username = "";

  show("login-screen", true);
  show("register-screen", false);
  show("blocked-payment-screen", false);
  show("owner-screen", false);
  show("reseller-screen", false);
}

function openPanel() {
  show("login-screen", false);
  show("owner-screen", role === "owner");
  show("reseller-screen", role === "reseller");

  if (role === "owner") {
    loadOwner();
  }

  if (role === "reseller") {
    loadReseller();
  }
}

// CADASTRO PUBLICO
$("show-register").addEventListener("click", () => {
  show("login-screen", false);
  show("register-screen", true);
  message("register-result", "");
});
$("back-to-login").addEventListener("click", () => {
  show("register-screen", false);
  show("login-screen", true);
});
$("register-form").addEventListener("submit", async event => {
  event.preventDefault();
  const password = $("register-password").value;
  if (password !== $("register-password-confirm").value) {
    message("register-result", "As senhas não conferem.", "error");
    return;
  }
  const button = event.submitter || $("register-form").querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    const response = await fetch(`${API_BASE}/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("register-username").value.trim(), password })
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "Não foi possível criar a conta.");
    $("username").value = $("register-username").value.trim();
    $("password").value = "";
    $("register-form").reset();
    show("register-screen", false);
    show("login-screen", true);
    message("login-result", "Conta criada! Faça login e compre créditos para começar a gerar Keys.", "success");
  } catch (error) {
    message("register-result", error.message, "error");
  } finally {
    button.disabled = false;
  }
});

// LOGIN

$("login-form").addEventListener("submit", async event => {
  event.preventDefault();

  const button = $("login-button");
  button.disabled = true;

  message("login-result", "Verificando seus dados...");

  try {
    const data = await api("/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: $("username").value.trim(),
        password: $("password").value
      })
    });

    token = data.token;
    role = data.role;
    username = data.username;

    localStorage.setItem("equip_token", token);
    localStorage.setItem("equip_role", role);
    localStorage.setItem("equip_username", username);

    $("password").value = "";

    openPanel();
  } catch (error) {
    if (error.code === "ACCOUNT_BLOCKED") {
      const pix = error.data?.pix || {};
      show("login-screen", false);
      show("owner-screen", false);
      show("reseller-screen", false);
      show("blocked-payment-screen", true);
      $("blocked-payment-user").textContent = error.data.username || "";
      $("blocked-payment-copy").value = pix.pixCopyPaste || pix.pixKey || "PIX ainda não cadastrado pelo administrador.";
      if (pix.pixQrImage) {
        $("blocked-payment-qr").src = pix.pixQrImage;
        show("blocked-payment-qr", true);
      } else {
        show("blocked-payment-qr", false);
      }
      $("blocked-payment-status").textContent = "Pagamento pendente de confirmação do administrador.";
    } else {
      message("login-result", error.message, "error");
    }
  } finally {
    button.disabled = false;
  }
});

// PAINEL DO DONO

async function loadOwner() {
  await Promise.all([
    loadResellers(),
    loadPayments(),
    loadPix(),
    loadCreditOrders()
  ]);
}

async function loadResellers() {
  const container = $("reseller-list");
  container.textContent = "Carregando...";

  try {
    const data = await api("/owner/resellers");

    if (!data.resellers.length) {
      container.textContent = "Nenhum revendedor cadastrado.";
      return;
    }

    container.innerHTML = data.resellers.map(user => `
      <div class="reseller-card">
        <h3>${escapeHTML(user.username)}</h3>
        <p>Keys geradas: ${user.generated}</p>
        <p>Créditos: ${user.credits ?? 0}</p>
        <p>Limite: ${user.unlimited ? "Ilimitado" : user.key_limit}</p>
        <p>Acesso até: ${user.access_until
          ? escapeHTML(new Date(user.access_until).toLocaleDateString("pt-BR"))
          : "Sem vencimento"}</p>
        <p>Status: ${user.active ? "Ativo" : "Bloqueado"}</p>

        <button data-action="edit" data-id="${escapeHTML(user.id)}">
          EDITAR
        </button>

        <button data-action="toggle" data-id="${escapeHTML(user.id)}"
          data-active="${user.active ? "1" : "0"}">
          ${user.active ? "BLOQUEAR" : "ATIVAR"}
        </button>

        <button data-action="delete" data-id="${escapeHTML(user.id)}">
          REMOVER
        </button>
      </div>
    `).join("");

  } catch (error) {
    container.textContent = error.message;
  }
}

$("reseller-list").addEventListener("click", async event => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;

  const id = button.dataset.id;
  const action = button.dataset.action;

  try {
    if (action === "delete") {
      if (!await appConfirm("Tem certeza que deseja remover este revendedor?", "REMOVER REVENDEDOR")) return;

      await api(`/owner/resellers/${encodeURIComponent(id)}`, {
        method: "DELETE"
      });
    }

    if (action === "toggle") {
      const active = button.dataset.active === "1";

      await api(`/owner/resellers/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: JSON.stringify({ active: !active })
      });
    }

    if (action === "edit") {
      const values = await appModal({
        title: "EDITAR REVENDEDOR",
        description: "Personalize o limite de keys e o prazo de acesso desta conta.",
        confirmText: "SALVAR ALTERAÇÕES",
        fields: [
          { name: "limit", label: "LIMITE DE KEYS (número ou ilimitado)", value: "ilimitado", required: true },
          { name: "days", label: "PRAZO DE ACESSO EM DIAS (0 = sem vencimento)", type: "number", min: 0, max: 3650, value: 30, required: true }
        ]
      });
      if (!values) return;
      const unlimited = values.limit.trim().toLowerCase() === "ilimitado";
      const limit = unlimited ? null : Number(values.limit);
      const days = Number(values.days);
      if (!unlimited && (!Number.isInteger(limit) || limit < 1 || limit > 100000)) {
        await appAlert("Informe um limite válido ou digite ilimitado.", "LIMITE INVÁLIDO");
        return;
      }
      if (!Number.isInteger(days) || days < 0 || days > 3650) {
        await appAlert("O prazo deve ser entre 0 e 3650 dias.", "PRAZO INVÁLIDO");
        return;
      }
      await api(`/owner/resellers/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: JSON.stringify({ unlimited, limit, accessDays: days === 0 ? null : days })
      });
    }

    await loadResellers();
  } catch (error) {
    appAlert(error.message);
  }
});

// CRIAR REVENDEDOR

$("show-create-reseller").addEventListener("click", () => {
  show(
    "create-reseller-area",
    $("create-reseller-area").hidden
  );
});

$("create-reseller-form").addEventListener("submit", async event => {
  event.preventDefault();

  const limitValue = $("new-limit").value;
  const accessValue = $("new-access-days").value;

  const body = {
    username: $("new-username").value.trim(),
    password: $("new-password").value,
    unlimited: limitValue === "unlimited",
    limit: limitValue === "unlimited" ? null : Number(limitValue),
    accessDays: accessValue === "unlimited" ? null : Number(accessValue)
  };

  try {
    await api("/owner/resellers", {
      method: "POST",
      body: JSON.stringify(body)
    });

    message("create-reseller-result", "Revendedor criado com sucesso!", "success");

    $("create-reseller-form").reset();
    await loadResellers();

  } catch (error) {
    message("create-reseller-result", error.message, "error");
  }
});

// PAGAMENTOS

async function loadPayments() {
  const container = $("payment-list");
  container.textContent = "Carregando...";

  try {
    const data = await api("/owner/payments");

    const pending = data.payments.filter(
      payment => payment.status === "pending"
    );

    if (!pending.length) {
      container.textContent = "Nenhum pagamento pendente.";
      return;
    }

    container.innerHTML = pending.map(payment => `
      <div class="payment-card">
        <p>Revendedor: ${escapeHTML(payment.username)}</p>
        <p>Prazo: ${payment.renewal_days} dias</p>
        <p>Valor: ${payment.amount
          ? "R$ " + Number(payment.amount).toFixed(2)
          : "Não informado"}</p>

        <button data-payment="${escapeHTML(payment.id)}"
          data-action="approve">APROVAR</button>

        <button data-payment="${escapeHTML(payment.id)}"
          data-action="reject">RECUSAR</button>
      </div>
    `).join("");

  } catch (error) {
    container.textContent = error.message;
  }
}

$("payment-list").addEventListener("click", async event => {
  const button = event.target.closest("button[data-payment]");
  if (!button) return;

  const action = button.dataset.action;

  if (!await appConfirm(`Deseja ${action === "approve" ? "aprovar" : "recusar"} este pagamento?`, "PAGAMENTO")) {
    return;
  }

  try {
    await api(`/owner/payments/${encodeURIComponent(button.dataset.payment)}`, {
      method: "PATCH",
      body: JSON.stringify({ action })
    });

    await loadPayments();
    appAlert("Pagamento atualizado!");

  } catch (error) {
    appAlert(error.message);
  }
});

// PIX

async function loadPix() {
  try {
    const data = await api("/pix");
    $("pix-key").value = data.pixKey || "";
    $("pix-copy-paste").value = data.pixCopyPaste || "";
    $("key-price").value = (data.keyPriceCents || 50) / 100;
    window.savedQrImage = data.pixQrImage || "";
  } catch (error) {
    message("pix-result", error.message, "error");
  }
}

$("pix-form").addEventListener("submit", async event => {
  event.preventDefault();

  try {
    let qrImage = window.savedQrImage || "";
    const file = $("pix-qr-file").files[0];
    if (file) qrImage = await new Promise((resolve, reject) => {
      const reader = new FileReader(); reader.onload = () => resolve(reader.result); reader.onerror = reject; reader.readAsDataURL(file);
    });
    await api("/owner/pix", {
      method: "PUT",
      body: JSON.stringify({
        pixKey: $("pix-key").value.trim(),
        pixCopyPaste: $("pix-copy-paste").value.trim(),
        keyPriceCents: Math.round(Number($("key-price").value) * 100),
        pixQrImage: qrImage
      })
    });
    window.savedQrImage = qrImage;

    message("pix-result", "Chave Pix salva!", "success");

  } catch (error) {
    message("pix-result", error.message, "error");
  }
});

// PAINEL DO REVENDEDOR

async function loadReseller() {
  try {
    const [account, keys, pix] = await Promise.all([
      api("/reseller/me"),
      api("/reseller/keys"),
      api("/pix")
    ]);

    $("reseller-username").textContent = account.username;
    $("reseller-credits").textContent = account.credits ?? 0;
    $("unit-key-price").textContent = (account.keyPriceCents / 100).toLocaleString('pt-BR',{style:'currency',currency:'BRL'});
    updateCreditTotal();
    window.currentPixData = pix;
    if (pix.pixQrImage) { $("reseller-qr").src = pix.pixQrImage; $("reseller-qr").hidden = false; } else { $("reseller-qr").hidden = true; }
    $("reseller-copy-paste").textContent = pix.pixCopyPaste || pix.pixKey || 'PIX ainda não configurado.';

    $("reseller-limit").textContent =
      account.unlimited ? "Ilimitado" : account.limit;

    $("reseller-generated").textContent = account.generated;

    $("reseller-remaining").textContent =
      account.unlimited ? "Ilimitado" : account.remaining;

    $("reseller-expiration").textContent =
      account.accessUntil
        ? new Date(account.accessUntil).toLocaleDateString("pt-BR")
        : "Sem vencimento";

    $("payment-pix-key").textContent =
      pix.pixKey || "O administrador ainda não cadastrou uma chave Pix.";

    $("my-keys-list").innerHTML = keys.keys.length
      ? keys.keys.map(key => `
          <div class="key-card">
            <p>ID: ${escapeHTML(key.id)}</p>
            <p>Criada: ${escapeHTML(new Date(key.created_at).toLocaleDateString("pt-BR"))}</p>
            <p>Validade: ${key.expires_at
              ? escapeHTML(new Date(key.expires_at).toLocaleDateString("pt-BR"))
              : "Sem vencimento"}</p>
            <p>Status: ${key.revoked ? "Revogada" : "Ativa"}</p>
          </div>
        `).join("")
      : "Você ainda não gerou nenhuma key.";

    const expired = account.accessUntil &&
      Date.now() >= Date.parse(account.accessUntil);

    show("expired-screen", !!expired);
    show("generate-key-form", !expired);
    show("payment-area", !!expired);

  } catch (error) {
    if (error.message.toLowerCase().includes("expirou")) {
      show("expired-screen", true);
      show("generate-key-form", false);
      show("payment-area", true);
    } else {
      appAlert(error.message);
      logout();
    }
  }
}

// GERAR KEY

$("generate-key-form").addEventListener("submit", async event => {
  event.preventDefault();

  const value = $("key-expiration").value;

  try {
    const expiration = value === "1h"
      ? { expiresInHours: 1 }
      : { expiresInDays: value === "unlimited" ? null : Number(value) };
    const data = await api("/reseller/keys", {
      method: "POST",
      body: JSON.stringify(expiration)
    });

    $("generated-key").textContent = `KEY GERADA: ${data.key}`;
    const copied = await appModal({
      title: "KEY GERADA COM SUCESSO",
      description: `Sua nova key é: ${data.key}\n\nCopie e guarde essa key em local seguro.`,
      confirmText: "COPIAR KEY",
      cancelText: "FECHAR"
    });
    if (copied) {
      try { await navigator.clipboard.writeText(data.key); await appAlert("Key copiada com sucesso!", "COPIADO"); }
      catch { await appAlert("Não foi possível copiar automaticamente. Copie a key exibida no painel."); }
    }
    await loadReseller();

  } catch (error) {
    message("generated-key", error.message, "error");
  }
});

// COPIAR PIX

$("copy-pix").addEventListener("click", async () => {
  const pix = $("payment-pix-key").textContent;

  if (!pix || pix.includes("não cadastrou")) {
    appAlert("Chave Pix indisponível.");
    return;
  }

  try {
    await navigator.clipboard.writeText(pix);
    appAlert("Chave Pix copiada!");
  } catch {
    appAlert("Não foi possível copiar automaticamente.");
  }
});

// SOLICITAR RENOVAÇÃO

$("payment-form").addEventListener("submit", async event => {
  event.preventDefault();

  try {
    await api("/payments/request", {
      method: "POST",
      body: JSON.stringify({
        renewalDays: Number($("renewal-days").value)
      })
    });

    message(
      "payment-result",
      "Solicitação enviada! Aguarde a confirmação do administrador.",
      "success"
    );

  } catch (error) {
    message("payment-result", error.message, "error");
  }
});

// COMPRA DE CRÉDITOS
function updateCreditTotal() {
  const quantity = Math.max(0, Number($("credit-quantity").value) || 0);
  const cents = Math.round(Number(window.currentPixData?.keyPriceCents || 50) * quantity);
  $("credit-total").textContent = (cents / 100).toLocaleString('pt-BR',{style:'currency',currency:'BRL'});
}
$("credit-quantity").addEventListener('input', updateCreditTotal);
$("buy-credits-form").addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const result = await api('/credits/orders', { method:'POST', body:JSON.stringify({quantity:Number($("credit-quantity").value)}) });
    $("credit-buy-result").textContent = `Pedido criado: ${result.quantity} Keys — ${(result.totalCents/100).toLocaleString('pt-BR',{style:'currency',currency:'BRL'})}. Faça o PIX abaixo e aguarde a aprovação.`;
    show('credit-pix-area', true);
  } catch(error) { message('credit-buy-result', error.message, 'error'); }
});
$("copy-credit-pix").addEventListener('click', async () => {
  const value = window.currentPixData?.pixCopyPaste || window.currentPixData?.pixKey || '';
  if (!value) return appAlert('PIX não configurado.');
  await navigator.clipboard.writeText(value); appAlert('PIX copiado!');
});
async function loadCreditOrders() {
  const box = $("credit-order-list"); if (!box) return;
  try {
    const {orders} = await api('/owner/credit-orders');
    const pending = orders.filter(o => o.status === 'pending');
    box.innerHTML = pending.length ? pending.map(o => `<div class="payment-card"><p>${escapeHTML(o.username)} — ${o.quantity} Keys</p><p>Valor: R$ ${(o.total_cents/100).toFixed(2)}</p><button data-credit-order="${escapeHTML(o.id)}" data-action="approve">APROVAR</button> <button data-credit-order="${escapeHTML(o.id)}" data-action="reject">RECUSAR</button></div>`).join('') : 'Nenhum pedido pendente.';
  } catch(e) { box.textContent = e.message; }
}
$("credit-order-list").addEventListener('click', async e => {
  const b=e.target.closest('button[data-credit-order]'); if(!b)return;
  await api(`/owner/credit-orders/${encodeURIComponent(b.dataset.creditOrder)}`,{method:'PATCH',body:JSON.stringify({action:b.dataset.action})});
  loadCreditOrders(); appAlert('Pedido atualizado.');
});
$("load-all-keys").addEventListener('click', async () => {
  try { const {keys}=await api('/owner/keys'); $("all-keys-list").innerHTML=keys.map(k=>`<div class="key-card"><p>${escapeHTML(k.key || 'Key antiga não recuperável')}</p><p>${escapeHTML(k.label)}</p></div>`).join(''); }
  catch(e){appAlert(e.message)}
});

// DADOS COMPLETOS DO BACKUP DO GERADOR
$("load-backup-data").addEventListener("click", async () => {
  const status = $("backup-data-status");
  const output = $("backup-data-output");
  status.textContent = "Lendo os dados do gerador...";
  try {
    const data = await api("/owner/backup/data");
    output.textContent = JSON.stringify(data, null, 2);
    output.style.display = "block";
    status.textContent = "Dados carregados: " + Object.entries(data.counts || {}).map(([name, count]) => name + " " + count).join(" • ") + ".";
  } catch (error) {
    status.textContent = "Não consegui carregar os dados: " + error.message;
    output.style.display = "none";
    output.textContent = "";
  }
});

// TELA DE PAGAMENTO PARA CONTA BLOQUEADA
$("blocked-payment-copy-button").addEventListener("click", async () => {
  const value = $("blocked-payment-copy").value;
  if (!value || value.includes("não cadastrado")) return appAlert("O administrador ainda não configurou o Pix.");
  try { await navigator.clipboard.writeText(value); appAlert("Pix copia e cola copiado!"); }
  catch { appAlert("Não foi possível copiar. Selecione e copie o código manualmente."); }
});
$("blocked-payment-back").addEventListener("click", () => {
  show("blocked-payment-screen", false);
  show("login-screen", true);
});

// SAIR

$("owner-logout").addEventListener("click", logout);
$("reseller-logout").addEventListener("click", logout);

// RESTAURAR SESSÃO

if (token && (role === "owner" || role === "reseller")) {
  openPanel();
} else {
  logout();
}
