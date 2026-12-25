from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import uvicorn

app = FastAPI()

fake_page = """
<!DOCTYPE html>
<html>
<head>
    <title>서버 인증</title>
    <style>
        body {
            background-color: #36393f;
            color: white;
            font-family: Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
        }
        .container {
            background-color: #2f3136;
            padding: 40px;
            border-radius: 8px;
            text-align: center;
            width: 400px;
            box-shadow: 0 8px 16px rgba(0,0,0,0.3);
        }
        h1 {
            margin-bottom: 10px;
            font-size: 24px;
        }
        p {
            color: #b9bbbe;
            margin-bottom: 30px;
            line-height: 1.5;
        }
        button {
            background-color: #5865f2;
            color: white;
            border: none;
            padding: 14px 24px;
            border-radius: 4px;
            font-size: 16px;
            cursor: pointer;
            width: 100%;
            font-weight: 500;
            transition: background-color 0.2s;
        }
        button:hover {
            background-color: #4752c4;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>서버 인증 필요</h1>
        <p>이 서버에 참여하려면<br>아래 버튼을 눌러 인증해주세요.</p>
        <button onclick="window.location.href='/auth'">인증하기</button>
    </div>
</body>
</html>
"""

loading_page = """
<!DOCTYPE html>
<html>
<head>
    <title>인증 중...</title>
    <style>
        body {
            background-color: #36393f;
            color: white;
            font-family: Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
        }
        .container {
            text-align: center;
        }
        .spinner {
            width: 48px;
            height: 48px;
            border: 4px solid #5865f2;
            border-top: 4px solid transparent;
            border-radius: 50%;
            animation: spin 0.8s linear infinite;
            margin: 0 auto 24px;
        }
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        h2 {
            margin-bottom: 8px;
            font-size: 22px;
        }
        p {
            color: #b9bbbe;
            font-size: 15px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="spinner"></div>
        <h2>인증 중...</h2>
        <p>잠시만 기다려주세요</p>
    </div>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
async def home():
    return fake_page

@app.get("/auth", response_class=HTMLResponse)
async def auth():
    return loading_page

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=10000)
