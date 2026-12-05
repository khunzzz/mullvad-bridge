# mullvad-bridge — Mullvad на роутере как в приложении, но без приложения (OpenWrt, aarch64)

`mvctl` держит WireGuard-туннель до Mullvad на роутере: выбирает релей по стране, сам подбирает
обфускацию, переезжает на другой релей, если этот перестал отвечать. Для Podkop это локальный
SOCKS5 `127.0.0.1:1081`: списки секции `mullvad` уходят в интернет с IP Mullvad.

```
Podkop (секция mullvad) → socks5://127.0.0.1:1081 → sing-box: WireGuard → LWO или Shadowsocks → релей Mullvad
```

## Что так же, как в приложении, а что нет

- Выбор страны, города или сервера: `mvctl set de`, `mvctl set se-sto`, `mvctl set se-sto-demo-009`.
- Автоматический подбор: релеи выбранной локации перебираются по кругу, на каждом сначала LWO
  (UDP 53), затем Shadowsocks (UDP 443), затем обычный WireGuard (UDP 51820). Первый ответивший
  остаётся; после неудачи этот релей и метод временно получают более низкий приоритет.
- Нет QUIC и UDP-over-TCP: они существуют только внутри приложения Mullvad. Поэтому возможны
  серверы, где телефон подключается, а роутер нет. Тогда другая локация или другой релей.
- Нет kill switch, DAITA, multihop, split tunneling и IPv6 внутри туннеля: через Mullvad идёт
  только то, что привязано к секции Podkop.

## Установка

1. Закинуть на роутер:

```sh
cp settings.conf.example settings.conf
R=<IP роутера>
ssh root@$R 'mkdir -p /opt/mullvad-bridge'
python3 relay-info.py --snapshot relays-snapshot.json || exit 1
scp sing-box mvctl settings.conf relays-snapshot.json mullvad-bridge.init root@$R:/opt/mullvad-bridge/
```

2. На роутере привязать его к аккаунту одной командой. Номер счёта вводится как в приложении,
   с пробелами или без:

```sh
cd /opt/mullvad-bridge && chmod +x sing-box mvctl
./mvctl register 1234 5678 9012 3456
```

   `mvctl` сам генерирует WireGuard-ключ, регистрирует его на аккаунте и записывает
   `WG_ADDRESS` и `WG_PRIVATE_KEY` в `settings.conf`. Номер счёта он не хранит и не печатает.
   Ключ у роутера свой: на аккаунте их может быть пять, телефон своим продолжает пользоваться.

   Если роутер не достучался до `api.mullvad.net`, команда печатает две `curl`-команды для
   телефона или ПК и ждёт ответ через `mvctl import '<JSON>'`. Запасной путь без API —
   генератор на сайте Mullvad (аккаунт → WireGuard configuration file generator → Generate key):
   вписать `WG_ADDRESS` (`Address`) и `WG_PRIVATE_KEY` (`PrivateKey`) руками.

3. Запустить:

```sh
./mvctl locations                 # страны и число подходящих релеев
./mvctl plan                      # порядок, в котором будут перебираться релеи и методы
cp mullvad-bridge.init /etc/init.d/mullvad-bridge && chmod +x /etc/init.d/mullvad-bridge
service mullvad-bridge enable && service mullvad-bridge start
service mullvad-bridge check      # state: connected, relay, method; через 1–2 минуты после старта
```

   `LOCATION` в `settings.conf` — страна по умолчанию (`se`, `de`, `nl`…), менять можно потом
   командой.

4. Podkop, `/etc/config/podkop`:

```
config section 'mullvad'
	option connection_type 'proxy'
	option proxy_config_type 'url'
	option proxy_string 'socks5://127.0.0.1:1081'
	list community_lists '<список>'
```

`service podkop restart`. В LuCI: Services → Podkop → секция `mullvad` → Connection Type: Proxy →
Configuration Type: Connection URL → `socks5://127.0.0.1:1081` → списки → Save & Apply.

## Команды

```sh
mvctl status            # состояние: релей, метод, exit IP, что не вышло в прошлом круге
mvctl check             # то же плюс одна проверка туннеля прямо сейчас
mvctl set de            # страна
mvctl set se-sto        # город
mvctl set se-sto-demo-009 # конкретный сервер
mvctl locations         # страны: сколько релеев с обоими методами / с одним / только голый WG
mvctl locations se      # города страны
mvctl relays se         # релеи локации и методы на каждом
service mullvad-bridge reload   # переподключиться, не меняя локацию (новый exit IP)

mvctl register 1234123412341234   # привязать роутер к аккаунту: создаёт ключ, заполняет settings.conf
mvctl devices 1234123412341234    # ключи на аккаунте
mvctl unregister 1234123412341234 # снять ключ роутера с аккаунта
mvctl import '<JSON>'             # завершить привязку, начатую с другого устройства
```

`mvctl set` действует сразу: роутер переключается на новую локацию, повторять команду не нужно.

Номер счёта — это полный доступ к подписке. `mvctl` использует его только в момент команды,
не сохраняет и не печатает. Пересылать его никому не нужно, в том числе в чат.

## Что происходит само

- Старт: релеи локации перемешиваются, берётся до `MAX_RELAYS`. Каждый пробуется с LWO, затем с
  Shadowsocks; на кандидата уходит до `CONNECT_TIMEOUT` секунд. Ответившим считается туннель,
  через который открылся `am.i.mullvad.net`.
- Пока подключено: проверка каждые `CHECK_INTERVAL` секунд. `FAIL_THRESHOLD` неудач подряд —
  релей считается потерянным, круг начинается заново со следующим порядком. По умолчанию это
  около двух минут.
- Ни один кандидат не ответил: пауза 30 секунд, новый круг с новым порядком. Так до бесконечности.
- Раз в сутки список релеев обновляется через сам туннель; сетевые и форматные сбои повторяются до
  трёх раз, файл заменяется атомарно.
- Изменённый `settings.conf` подхватывается сам в течение нескольких секунд.
- `settings.conf`, runtime-каталог и файлы с ключами имеют права `0600`/`0700`; sing-box проверяет
  конфигурацию перед запуском, а память Go-процессов ограничена мягким лимитом `48MiB`.

## Настройки (`settings.conf`)

- `LOCATION` — страна, город или сервер.
- `METHODS` — порядок методов; по умолчанию `lwo,ss,plain`. `plain` — голый WireGuard, он стоит
  последним: его можно убрать, если провайдер блокирует незамаскированный WireGuard.
- `MAX_RELAYS` — сколько релеев локации в одном круге.
- `CONNECT_TIMEOUT`, `CHECK_INTERVAL`, `FAIL_THRESHOLD` — секунды.
- `LWO_PORT=53`, `SS_PORT=443`, `PLAIN_PORT=51820` — порты на стороне релея.
- `LWO_LISTEN_PORT=51820` — локальный UDP-порт роутера для LWO. Смени, если он занят (например,
  на роутере поднят свой WireGuard-сервер на 51820).

## Если не подключается

- `mvctl status`, `state: searching`: в `last_round` видно, что случилось с каждым кандидатом.
  `no tunnel within 15s` у всех — ни один релей локации не отвечает ни через LWO, ни через
  Shadowsocks: другая страна (`mvctl locations` показывает, где релеев больше) или у провайдера
  режут и это.
- `state: error` — ошибка в `settings.conf`, текст в `error`.
- `logread -e mvctl | tail -n 40` — полный журнал попыток.
- `mvctl check` — `FAILED` при `state: connected` значит, что туннель только что пропал и вот-вот
  сменится релей.

## Что внутри

- `mvctl` — менеджер туннеля, Go, статический linux/arm64, 1.8 МБ. Сам запускает sing-box и
  содержит LWO-переходник. Исходники в `src/mvctl-src`.
- `sing-box` — 1.14.7, linux/arm64, теги `with_gvisor,with_wireguard,with_utls`, UPX, 8.7 МБ.
  Не трогает `/usr/bin/sing-box` и podkop-engine.
- `relays-snapshot.json` — локальный файл, создаваемый при установке;
  `mvctl` обновляет его сам.
- `relay-info.py` — то же самое для ПК: ключи и адреса конкретного релея.
- `manual/` — ручной режим без менеджера: `lwo-proxy`, два шаблона конфига sing-box, procd-скрипты.
  Нужен, только если хочется зафиксировать один релей и один метод.
- `manual/config.vless-chain.json` — WireGuard внутри VLESS/REALITY, если VLESS когда-нибудь
  заработает (нужен Vision-сервер).

## Как это устроено

- LWO — обфускация из открытого клиента Mullvad (`tunnel-obfuscation/src/lwo/mod.rs`): заголовок
  пакета WireGuard XOR-ится открытым ключом релея, ответ — открытым ключом клиента. На проводе
  остаётся неотличимый от случайного UDP на порт 53. Это маскировка, не шифрование: содержимое
  и так шифрует WireGuard.
- Shadowsocks — их же способ «WireGuard over Shadowsocks» (`tunnel-obfuscation/src/shadowsocks.rs`):
  `aes-256-gcm` с фиксированным паролем на выделенном адресе релея, порт 443.
- WireGuard-ключ и адрес — из генератора Mullvad, туннель настоящий, exit IP — Mullvad.
- DNS: домены секции резолвит DNS-сервер внутри туннеля.

## Что проверено, а что нет

Проверено на amd64-сборках с теми же исходниками, релеи Mullvad эмулируются:

- Юнит-тесты `mvctl` и `lwo-proxy` (`go test`); тесты LWO повторяют тесты из исходника Mullvad.
- Менеджер end-to-end на трёх фальшивых релеях (живой LWO, живой Shadowsocks, мёртвый): мёртвый
  пропускается, подключение за 14 с; после убийства пути подключенного релея переезд на другой
  за 33–39 с (на тестовых интервалах); `mvctl set` переподключает за 2 с; при остановке за собой
  sing-box прибирает.
- Привязка к аккаунту: `register`, `devices`, `unregister`, `import` прогнаны на фальшивом API,
  повторяющем запросы приложения (по его исходникам), и на настоящем API с неверным номером:
  ответ `Bad account number (HTTP 400 INVALID_ACCOUNT)` показывается как есть.
- Оба метода по отдельности: SOCKS → WireGuard → обфускация → эмуляция релея → интернет,
  ~23 МБ/с, DNS внутри туннеля.

Не проверено:

- Настоящие релеи Mullvad: аккаунта у меня нет. LWO следует из открытого кода их клиента,
  Shadowsocks — из кода и интеропа с shadowsocks-rust.
- Успешная привязка ключа к настоящему аккаунту по той же причине.
- Проход через ТСПУ твоего провайдера — это покажет только запуск у тебя.
- ARM64-бинари собраны и проходят `upx -t`, но запускались только их amd64-близнецы.

## Пересборка

```sh
# mvctl и lwo-proxy
cd src/mvctl-src && go test ./... \
  && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o ../mvctl .

# sing-box
git clone --depth 1 --branch v1.14.7 https://github.com/SagerNet/sing-box && cd sing-box
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.7" \
  -tags with_gvisor,with_wireguard,with_utls -o sing-box ./cmd/sing-box
upx --best --lzma sing-box
```

`with_gvisor` обязателен: без него WireGuard-эндпоинт не создаётся.

## Источники

- Mullvad в заблокированных локациях: https://mullvad.net/help/connecting-to-mullvad-vpn-from-restrictive-locations
- Обфускация в клиенте Mullvad: https://github.com/mullvad/mullvadvpn-app/tree/main/tunnel-obfuscation
- Список релеев: https://api.mullvad.net/app/v1/relays
- Podkop, секции: https://podkop.net/docs/sections/
- sing-box, WireGuard endpoint: https://sing-box.sagernet.org/configuration/endpoint/wireguard/
