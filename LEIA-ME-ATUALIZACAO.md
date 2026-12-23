# Ritmo 2.1.0

## Como gerar o APK
Envie estes arquivos ao GitHub (branch main): o fluxo "Gerar APK do Ritmo" roda os testes,
compila e disponibiliza o artefato Ritmo-APK. Localmente: `gradle assembleDebug` (JDK 17, SDK 35, Gradle 8.9).

## Testado
- `tests/CoreTest.java`: 19 verificações (4 cenários, falhas de DNS com servidores locais, TCP, ocorrências).
- `tests/ui_test.py`: 14 verificações do index.html no Chromium, com ponte Android simulada.
- Checagem de tipos do Java contra assinaturas simplificadas do Android (não é o SDK real).

## NÃO testado (sem SDK nem aparelho)
Compilação real e APK; VPN em aparelho; DoH; notificação persistente; janela flutuante; permissões;
reinício do aparelho; serviços em segundo plano; login e sincronização Firebase.

## Roteiro no celular
1. Cadastrar um domínio e testar os 4 modos, conferindo que outros sites abrem (Wi-Fi e dados móveis).
2. Deslizar a notificação: ela deve voltar. Responder "Sim" e "Não".
3. Ligar a janela flutuante e repetir com o app fechado.
4. Alternar Wi-Fi/dados, reiniciar o aparelho e desligar tudo, conferindo a internet.

## Limites
- Não são detectados: DNS privado com provedor fixo, DNS seguro do navegador, outra VPN ou página em cache.
- Consultas ao mesmo domínio com menos de 10 minutos de intervalo contam como uma só tentativa.
- Aplicativos em segundo plano que contatem um domínio da lista também geram pergunta.
- "Forçar parada" no Android encerra os serviços e os avisos até o app ser aberto.
