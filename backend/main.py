"""应用入口：uvicorn backend.main:app"""
from __future__ import annotations

import os
import re
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import config, scheduler, store
from .api import app as api_app

FRONTEND_DIR = config.PROJECT_DIR / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not (config.PORTAL_TOKEN or config.PORTAL_TOKENS):
        raise RuntimeError(
            "未配置 PORTAL_TOKEN / PORTAL_TOKENS，拒绝启动：否则所有写接口都会 401，"
            "值班人员会误以为按钮坏了。请写入 conf/portal.env 或 /etc/zabbix-portal.env 后再启动。"
        )
    store.connect()
    store.update_settings({})
    if os.getenv("PORTAL_SCHEDULER", "1") == "1":
        scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(title="Service Radar", version=config.APP_VERSION, lifespan=lifespan)


@app.exception_handler(ValueError)
async def _value_error_handler(request: Request, exc: ValueError):
    """业务层校验失败返回 400。注意：异常处理器必须注册在真正对外的 app 上，
    注册在被 include_router 的子 app 上不会生效。"""
    return JSONResponse(status_code=400, content={"detail": str(exc)})


# 只有存活探测公开；资产清单、服务指纹、审计、配置一律要令牌。
# overview / summary / hosts/*/services 合起来就是完整资产与端口指纹，不能裸奔。
SENSITIVE_GET = re.compile(r"^/api/(?!health/?$).+")
# 仅允许指定只读导出接口支持 URL ?token=（方便浏览器地址栏直接查看/下载）；写接口绝不允许 URL 传令牌。
QUERY_TOKEN_GET_PATHS = {"/api/inventory/services"}


@app.middleware("http")
async def _require_token(request: Request, call_next):
    """写接口与敏感读接口要求 Bearer 令牌；操作人由令牌映射，不再信任 X-Actor。"""
    is_write = request.method in ("POST", "PUT", "PATCH", "DELETE")
    is_sensitive_read = request.method == "GET" and SENSITIVE_GET.match(request.url.path)
    used_query_token = False
    if request.url.path.startswith("/api/") and (is_write or is_sensitive_read):
        auth = request.headers.get("authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else request.headers.get("x-portal-token")
        if not token and not is_write and request.url.path in QUERY_TOKEN_GET_PATHS:
            q_token = (request.query_params.get("token") or "").strip()
            if q_token:
                token = q_token
                used_query_token = True
        user = config.token_user(token)
        if not user:
            return JSONResponse(
                status_code=401,
                content={"detail": "未授权：该接口需要访问令牌"},
            )
        request.state.actor = user
    response = await call_next(request)
    # 供自身与跨机端口探测识别 Service Radar 服务名与真实版本（兼容 Nginx 反代透传）
    response.headers["X-Service-Radar"] = f"Service Radar/{config.APP_VERSION}"
    if used_query_token:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
    # 静态文件保留 ETag 校验，但强制每次回源验证，避免改完 CSS 还命中旧缓存
    elif request.method in ("GET", "HEAD") and not request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "X-Portal-Token", "Content-Type"],
)
app.include_router(api_app.router)
app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
