# Стенд под учебную версию «1С:Предприятие 8.3» (Linux 64-bit).
#
# В образе только окружение: библиотеки, локаль, виртуальный экран
# (x11-apps, xdotool, imagemagick — снять снимок экрана и нажать кнопку,
# когда пакетный запуск упирается в окно; apache2 и curl — публикация базы
# и запросы к OData).
# Дистрибутив 1С в образ и в репозиторий не кладётся (лицензия): он лежит
# на хосте в ~/1c-stand/dist и ставится внутри контейнера в ~/1c-stand/opt
# (смонтирован как /opt/1cv8t — учебная версия ставится туда). Базы —
# в ~/1c-stand/bases (/bases).
#
# Ubuntu 22.04, а не 24.04: клиенту 1С нужна libwebkit2gtk-4.0, которой
# в 24.04 уже нет.
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Зеркало пакетов можно сменить, если основное недоступно:
#   --build-arg APT_MIRROR=http://mirror.yandex.ru/ubuntu
ARG APT_MIRROR=http://archive.ubuntu.com/ubuntu
RUN sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list \
    && apt-get update && apt-get install -y --no-install-recommends \
        locales ca-certificates \
        xvfb xauth x11-utils x11-apps xdotool imagemagick \
        libgtk-3-0 libwebkit2gtk-4.0-37 libenchant-2-2 libharfbuzz-icu0 \
        libgstreamer1.0-0 libgstreamer-plugins-base1.0-0 \
        libglu1-mesa libxslt1.1 libsm6 libfreetype6 libfontconfig1 \
        libgsf-1-114 libkrb5-3 libgssapi-krb5-2 unixodbc \
        fonts-liberation fonts-dejavu-core \
        tar gzip unzip file less procps sqlite3 \
        apache2 curl \
    && locale-gen ru_RU.UTF-8 en_US.UTF-8 \
    && rm -rf /var/lib/apt/lists/*

ENV LANG=ru_RU.UTF-8 LC_ALL=ru_RU.UTF-8

# Пользователь с тем же uid, что на хосте: файлы баз и журнала регистрации
# в смонтированных каталогах остаются доступны с хоста без sudo.
ARG UID=1000
RUN useradd -m -u ${UID} -s /bin/bash usr1c \
    && mkdir -p /opt/1cv8t /bases /dist \
    && chown usr1c:usr1c /bases

WORKDIR /bases
CMD ["bash"]
