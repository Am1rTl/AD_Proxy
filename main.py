from flask import Flask, request, render_template_string, redirect, url_for
import datetime

app = Flask(__name__)

# Хранилище в памяти
STORE = []

# HTML-шаблон прямо внутри файла
HTML_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Proxy Tester</title>
    <style>
        body { font-family: monospace; padding: 20px; max-width: 800px; margin: auto; }
        h2 { border-bottom: 1px solid #ccc; padding-bottom: 10px; }
        .form-group { margin-bottom: 15px; }
        input[type="text"] { padding: 8px; width: 300px; border: 1px solid #888; }
        button { padding: 8px 16px; cursor: pointer; background: #eee; border: 1px solid #888; }
        button:hover { background: #ddd; }
        .list-box { background: #f9f9f9; border: 1px solid #ddd; padding: 10px; margin-top: 20px; min-height: 100px; }
        .item { padding: 5px 0; border-bottom: 1px dashed #eee; }
        .item:last-child { border-bottom: none; }
        .timestamp { color: #888; font-size: 0.8em; margin-right: 10px; }
        .term-btn { float: right; font-size: 0.8em; }
    </style>
</head>
<body>

    <h2>🔐 AD CTF Proxy Tester</h2>

    <div class="form-group">
        <form action="/add" method="POST">
            <input type="text" name="flag_value" placeholder="Введи флаг или текст..." required autofocus>
            <button type="submit">Отправить (POST)</button>
        </form>
    </div>

    <div class="form-group">
        <a href="/"><button>🔄 Обновить / Показать все</button></a>
        <form action="/print_terminal" method="POST" style="display:inline;">
            <button type="submit">🖨 Вывести в терминал сервера</button>
        </form>
    </div>

    <h3>Сохраненные строки:</h3>
    <div class="list-box">
        {% if not items %}
            <div style="color: #999;">Пока ничего нет...</div>
        {% endif %}
        {% for item in items %}
            <div class="item">
                <span class="timestamp">[{{ item.time }}]</span>
                <strong>{{ item.value }}</strong>
            </div>
        {% endfor %}
    </div>

</body>
</html>
"""

@app.route('/', methods=['GET'])
def index():
    return render_template_string(HTML_TEMPLATE, items=reversed(STORE))

@app.route('/add', methods=['POST'])
def add_value():
    val = request.form.get('flag_value')
    if val:
        entry = {
            'value': val,
            'time': datetime.datetime.now().strftime("%H:%M:%S")
        }
        STORE.append(entry)
        print(f"[+] New entry added: {val}")  # Дублируем в терминал сразу при добавлении
    return redirect(url_for('index'))

@app.route('/print_terminal', methods=['POST'])
def print_terminal():
    print("\n" + "="*40)
    print(f"CURRENT STORE DUMP ({len(STORE)} items):")
    for idx, item in enumerate(STORE, 1):
        print(f"{idx}. [{item['time']}] {item['value']}")
    print("="*40 + "\n")
    return redirect(url_for('index'))

if __name__ == '__main__':
    # Запускаем на 0.0.0.0 чтобы слушать все интерфейсы
    print("Сервис запущен. Открой http://127.0.0.1:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)
