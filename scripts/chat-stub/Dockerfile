# Заглушка Open WebUI для проверки install-chat.sh (scripts/linux-check.py):
# те же переменные, тот же запуск и те же адреса API, что установщик и
# проверка берут у настоящего образа, без его четырёх гигабайт.
FROM python:3.12-slim
WORKDIR /app/backend
COPY start.sh webui.py ./
# Модель чтения документов в образе — как у настоящего (P-913): установщик
# кладёт её в папку данных.
RUN mkdir -p /app/backend/data/cache/embedding && echo stub > /app/backend/data/cache/embedding/model.txt
# Страница чата: по ней page.py установщика считает, какие скрипты её собственные.
COPY index.html /app/build/index.html
COPY frame.js /app/build/_app/immutable/chunks/frame.js
CMD ["bash", "start.sh"]
