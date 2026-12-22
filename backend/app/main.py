"""FastAPI application entry point for ScamShield."""

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes.analysis import router as analysis_router
from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.schemas.analysis import HealthResponse
from app.schemas.errors import ErrorDetail, ErrorResponse

logger = get_logger("main")


def create_app() -> FastAPI:
    """Create and configure the ScamShield FastAPI application."""
    settings = get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "India-first, privacy-first financial scam indicator analysis API. "
            "Stateless MVP: user submissions are processed in memory and not stored."
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        _ = request
        details: list[ErrorDetail] = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", []) if part != "body")
            details.append(
                ErrorDetail(
                    field=loc or None,
                    message=str(err.get("msg", "Invalid input value.")),
                )
            )
        body = ErrorResponse(
            error="validation_error",
            message="Please provide valid input and try again.",
            details=details,
        )
        return JSONResponse(status_code=422, content=body.model_dump())

    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        request: Request,
        exc: HTTPException,
    ) -> JSONResponse:
        _ = request
        body = ErrorResponse(
            error="http_error",
            message=str(exc.detail) if exc.detail else "Request failed.",
        )
        return JSONResponse(status_code=exc.status_code, content=body.model_dump())

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        _ = request
        logger.error("unhandled_error type=%s", type(exc).__name__)
        body = ErrorResponse(
            error="internal_error",
            message="An unexpected error occurred while analyzing the request.",
        )
        return JSONResponse(status_code=500, content=body.model_dump())

    def _build_health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service=settings.app_name,
            version=settings.app_version,
            modules={
                "message": "active",
                "url": "active",
                "qr": "active",
                "phone": "active",
                "investment": "active",
            },
        )

    @app.get("/health", response_model=HealthResponse, tags=["health"])
    async def health_check() -> HealthResponse:
        """Return service health status and module availability."""
        return _build_health()

    @app.get(
        f"{settings.api_v1_prefix}/health",
        response_model=HealthResponse,
        tags=["health"],
    )
    async def health_check_v1() -> HealthResponse:
        """Versioned health-check endpoint."""
        return _build_health()

    app.include_router(analysis_router, prefix=settings.api_v1_prefix)

    return app


app = create_app()
