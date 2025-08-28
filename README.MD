Требуется написать скрипт на python3.
Входные данные: дамп зоны bind
Задача:
для всех записей CNAME произвести резолвинг в IP адрес
далее для всех IP адресов найти название автономной системы (origin:)

Вывод: 
имя хоста<TAB>IP адрес<TAB>CIDR (route:)<TAB>номер автономной системы (origin:)<TAB>организация (descr:)

<TAB> -- символ табуляции

Пример входных данных:
*.rs.premier.one.	1200	IN	A	193.232.151.140
*.rs2.premier.one.	1200	IN	A	193.232.151.146
9may.premier.one.	1200	IN	CNAME	premier.one.
admin.premier.one.	1200	IN	CNAME	site-ext-242362111.eu-north-1.elb.amazonaws.com.
afl.premier.one.	1200	IN	A	91.207.59.162
ak._domainkey.premier.one. 3600	IN	TXT	"v=DKIM1;k=rsa;p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCw1kS3OE85Q44k+kWUB8h/K8ut+pLvBkEhNOhPy4SqMWTdQYCoPz1NDqYxXu9wmuWORuy+ab7OWmSK6zvbxL6/IQNmd283VjYd3l1CkfLpL/eoEZkEffNqRLk1tzjvLbD5M01c7Tq6tERsePn6zEPi6rlZeXZbXVlU60f5YmwnBwIDAQAB"
altcraft.premier.one.	1200	IN	NS	ns1.getintent.com.
altcraft.premier.one.	1200	IN	NS	ns2.getintent.ru.
altcraft.premier.one.	1200	IN	NS	ns3.getintent.net.
antispam.premier.one.	1200	IN	CNAME	site-ext-242362111.eu-north-1.elb.amazonaws.com.
app.premier.one.	1200	IN	A	194.190.77.89
auchan.premier.one.	3600	IN	A	193.232.151.166

Пример вывода:
*.rs.premier.one.<TAB>193.232.151.140<TAB>193.232.148.0/22<TAB>AS48061<TAB>GPM Digital Technologies

---

Установка зависимостей:

Для первой версии (с whois.cymru.com API):

bash
pip install requests
Для второй версии (с ipwhois):

bash
pip install ipwhois
Использование:

bash
cat zone.dump | python3 script.py
Особенности скрипта:

Парсит BIND zone dump и извлекает CNAME записи

Резолвит CNAME в IP адреса

Для каждого IP получает информацию об автономной системе

Использует многопоточность для ускорения обработки

Обрабатывает ошибки резолвинга и whois запросов

Выводит результаты в требуемом формате

Скрипт корректно обработает ваш пример входных данных и выдаст вывод в требуемом формате.
