from flask import Flask, request
from checker import check_threat

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def home():
    result = None

    if request.method == "POST":
        user_input = request.form.get("ioc", "")
        result = check_threat(user_input)

    result_html = ""
    if result:
        result_html = f"""
        <div class="result">
            <h3>Analysis Result</h3>
            <p><strong>Input:</strong> {result['input']}</p>
            <p><strong>Type:</strong> {result['type']}</p>
            <p><strong>Status:</strong> {result['status']}</p>
            <p><strong>Severity:</strong> {result['severity']}</p>
            <p><strong>Message:</strong> {result['message']}</p>
        </div>
        """

    return f"""
    <html>
    <head>
        <title>Threat Intelligence Aggregator</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background-color: #f4f4f4;
                padding: 40px;
            }}
            .container {{
                background: white;
                padding: 30px;
                border-radius: 10px;
                max-width: 700px;
                margin: auto;
                box-shadow: 0 0 10px rgba(0,0,0,0.1);
            }}
            h1 {{
                text-align: center;
                color: #333;
            }}
            input[type=text] {{
                width: 100%;
                padding: 12px;
                margin-top: 10px;
                margin-bottom: 20px;
                border: 1px solid #ccc;
                border-radius: 5px;
            }}
            input[type=submit] {{
                background-color: #007bff;
                color: white;
                padding: 10px 20px;
                border: none;
                border-radius: 5px;
                cursor: pointer;
            }}
            .result {{
                margin-top: 20px;
                padding: 20px;
                border-radius: 8px;
                background: #f9f9f9;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Threat Intelligence Aggregator</h1>
            <form method="POST">
                <label>Enter IP / Domain / URL / File Hash:</label>
                <input type="text" name="ioc" required>
                <input type="submit" value="Check Threat">
            </form>
            {result_html}
        </div>
    </body>
    </html>
    """

if __name__ == "__main__":
    app.run(debug=True)