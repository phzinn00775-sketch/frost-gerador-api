EQUIP GENERATION — PROJETO INICIAL

Arquivos:
- index.html: estrutura da página
- style.css: visual preto e vermelho
- app.js: validação da key pela API

COMO TESTAR
1. Extraia o ZIP.
2. Abra a pasta e dê dois cliques em index.html.
3. Digite uma key de teste e clique em VALIDAR ACESSO.

API configurada:
https://frost-gerador-api.onrender.com
Rota usada:
POST /auth/validate
Corpo enviado:
{ "key": "SUA_KEY" }

IMPORTANTE
Este é o projeto inicial da interface. A integração depende de a API aceitar o campo "key" e retornar um JSON com valid: true, ok: true ou success: true quando a key for válida. Se a API usar outro formato, será necessário ajustar app.js.

NUNCA coloque ADMIN_TOKEN, senha administrativa ou qualquer segredo no HTML/JavaScript do navegador. O painel administrativo deverá usar um backend protegido.

PUBLICAR NA VERCEL
1. Envie os arquivos da pasta para um repositório GitHub.
2. Na Vercel, importe esse repositório.
3. Como é um site estático, não precisa de comando de build. A pasta raiz é a própria pasta do projeto.

Observação: o banco SQLite no serviço gratuito pode não manter os dados após reinicializações/implantações. Confirme armazenamento persistente antes de usar keys importantes em produção.
