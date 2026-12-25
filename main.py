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
        }
        button {
            background-color: #5865f2;
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 4px;
            font-size: 16px;
            cursor: pointer;
            width: 100%;
        }
        button:hover {
            background-color: #4752c4;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>서버 인증 필요</h1>
        <p>이 서버에 참여하려면 인증이 필요합니다.</p>
        <button onclick="window.location.href='/auth'">인증하기</button>
    </div>
</body>
</html>
"""

@app.get("/auth")
async def auth():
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
            width: 50px;
            height: 50px;
            border: 5px solid #5865f2;
            border-top: 5px solid transparent;
            border-radius: 50%;
            animation: spin 1s linear infinite;
            margin: 0 auto 20px;
        }
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        h2 {
            margin-bottom: 10px;
        }
        p {
            color: #b9bbbe;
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
    return HTMLResponse(loading_page)
if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=10000)
