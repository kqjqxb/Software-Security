#!/usr/bin/env bash
# Регресійні тести контролю доступу для NodeGoat (профіль варіанта 11).
# Кожен тест відтворює одну підтверджену вразливість проти живої цілі та
# перевіряє БЕЗПЕЧНУ поведінку. До виправлень тести падають (вразливість
# присутня), після виправлень — проходять.
#
# Запуск:  BASE=http://127.0.0.1:4000 ./access_control_test.sh
set -u
BASE="${BASE:-http://127.0.0.1:4000}"
JAR="$(mktemp)"
pass=0; fail=0

csrf() { # витягує маркер _csrf зі сторінки $1, зберігаючи cookie сесії у $JAR
    curl -s -c "$JAR" -b "$JAR" "$BASE/$1" \
        | sed -n 's/.*name="_csrf"[^>]*value="\([^"]*\)".*/\1/p' | head -1
}
login() { # $1=user $2=pass (отримує токен, як справжній браузер)
    : > "$JAR"
    local t; t=$(csrf login)
    curl -s -c "$JAR" -b "$JAR" -o /dev/null \
        --data-urlencode "userName=$1" --data-urlencode "password=$2" \
        --data-urlencode "_csrf=$t" "$BASE/login"
}
# secure(опис, умова-команда…): команда повертає 0, якщо система в безпечному стані
secure() {
    local msg="$1"; shift
    if "$@"; then echo "  PASS  $msg"; pass=$((pass+1));
    else echo "  FAIL  $msg"; fail=$((fail+1)); fi
}
absent()  { ! echo "$1" | grep -q "$2"; }           # рядок $2 відсутній у $1
notcode() { [ "$1" != "$2" ]; }                     # код $1 не дорівнює $2

echo "Ціль: $BASE"
login user1 User1_123

# V1 (CWE-639). IDOR: user1 (id 2) не повинен читати алокації user2 (id 3).
b=$(curl -s -b "$JAR" "$BASE/allocations/3")
secure "V1 IDOR /allocations/3 не розкриває дані user2" absent "$b" "Smith"

# V2 (CWE-862). Function-level access control: /benefits лише для адміністратора.
c=$(curl -s -b "$JAR" -o /dev/null -w "%{http_code}" "$BASE/benefits")
secure "V2 user1 не отримує адмінський /benefits (код $c)" notcode "$c" "200"

# V3 (CWE-384). Фіксація сесії: id має змінюватися після входу.
: > "$JAR"; t=$(csrf login)
pre=$(grep -iE 'sessionId|connect.sid' "$JAR" | awk '{print $NF}')
curl -s -c "$JAR" -b "$JAR" -o /dev/null --data-urlencode "userName=user1" \
    --data-urlencode "password=User1_123" --data-urlencode "_csrf=$t" "$BASE/login"
post=$(grep -iE 'sessionId|connect.sid' "$JAR" | awk '{print $NF}')
secure "V3 ідентифікатор сесії змінюється після входу" notcode "$pre" "$post"

# V4 (CWE-943). NoSQL-ін'єкція через $where у параметрі threshold.
login user1 User1_123
inj=$(curl -s -b "$JAR" -G "$BASE/allocations/2" --data-urlencode "threshold=0';return true;'")
secure "V4 ін'єкція threshold не повертає чужі алокації" absent "$inj" "Will"

# V5 (CWE-352). CSRF: крос-сайтовий POST /benefits без токена відхилено.
c=$(curl -s -b "$JAR" -o /dev/null -w "%{http_code}" -H "Origin: https://attacker.example" \
        --data-urlencode "userId=2" --data-urlencode "benefitStartDate=2088-08-08" "$BASE/benefits")
secure "V5 крос-сайтовий POST /benefits відхилено (код $c)" notcode "$c" "200"

# V6 (CWE-601). Відкрите перенаправлення /learn?url= на зовнішній домен.
loc=$(curl -s -b "$JAR" -o /dev/null -w "%{redirect_url}" "$BASE/learn?url=https://attacker.example/phish")
secure "V6 /learn не перенаправляє на зовнішній домен" absent "$loc" "attacker.example"

echo "Разом: $pass пройдено, $fail впало"
rm -f "$JAR"
[ "$fail" -eq 0 ]
