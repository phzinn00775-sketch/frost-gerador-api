# Frost Gerador API

Configure no Render: `ADMIN_TOKEN`, `SESSION_SECRET`, `OWNER_USERNAME`, `OWNER_PASSWORD`, `KEY_ENCRYPTION_SECRET` e `DB_PATH` apontando para o Persistent Disk (ex.: `/var/data/keys.db`).

A API preserva as rotas existentes e adiciona compra de créditos por PIX com aprovação manual. Cada Key gerada custa 1 crédito; o preço por Key é configurável no painel. Keys novas são guardadas com hash e criptografia AES-256-GCM. Keys antigas, sem valor criptografado, não podem ser recuperadas.

Não publique banco de dados nem segredos no GitHub.
