# Заглушка Open WebUI для проверки install-chat.sh (scripts/linux-check.py):
# те же переменные, тот же запуск и те же адреса API, что установщик и
# проверка берут у настоящего образа, без его четырёх гигабайт.
FROM python:3.12-slim
WORKDIR /app/backend
COPY start.sh webui.py ./
CMD ["bash", "start.sh"]
