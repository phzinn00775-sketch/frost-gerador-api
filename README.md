# Frost Gerador API

Configure no Render: `ADMIN_TOKEN`, `SESSION_SECRET`, `OWNER_USERNAME`, `OWNER_PASSWORD`, `KEY_ENCRYPTION_SECRET` e `DB_PATH` apontando para o Persistent Disk (ex.: `/var/data/keys.db`).

Backup privado pelo bot do Discord:
- Configure BACKUP_TOKEN no Render como um segredo forte.
- Configure KEYGEN_BACKUP_TOKEN no .env do bot com exatamente o mesmo valor.
- O bot usa /backup-gerador para configurar o canal privado. Ele publica snapshots criptografados a cada 10 segundos e restaura o snapshot mais recente se a API iniciar com o banco vazio.
- As rotas internas são GET /backup/status, GET /backup/export e POST /backup/restore. Todas exigem Authorization: Bearer BACKUP_TOKEN.
- O backup inclui revendedores, hashes de senha, créditos, ledger, keys, estado de revogação e as datas originais de criação/expiração. O arquivo anexado ao Discord é criptografado com BACKUP_ENCRYPTION_SECRET, ou com KEY_ENCRYPTION_SECRET/SESSION_SECRET se não houver uma variável específica. Mantenha a mesma chave de criptografia para conseguir restaurar.
- O bot só restaura automaticamente quando a API informa que não há revendedores nem keys. A restauração manual também não sobrescreve um banco que ainda contém dados.
- O painel do dono publicado no Vercel consulta GET /owner/backup/data na API do Render para mostrar os registros restaurados. Novas keys usam o prefixo PHZINNN-; keys já emitidas continuam com o valor original para não invalidar as cópias dos clientes.

A API preserva as rotas existentes e adiciona compra de créditos por PIX com aprovação manual. Cada Key gerada custa 1 crédito; o preço por Key é configurável no painel. Keys novas são guardadas com hash e criptografia AES-256-GCM. Keys antigas, sem valor criptografado, não podem ser recuperadas.

Não publique banco de dados nem segredos no GitHub.
