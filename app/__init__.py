from pathlib import Path

from flask import Flask

from .config import Config
from .extensions import mongo
from .models import ensure_indexes, purge_expired_codes


def create_app(config_class: type[Config] = Config) -> Flask:
    """Application factory used by Flask CLI and tests."""
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.config.from_object(config_class)

    register_extensions(app)
    register_blueprints(app)
    configure_logging(app)

    with app.app_context():
        ensure_indexes()
        purge_expired_codes()

    return app


def register_extensions(app: Flask) -> None:
    """Bind Flask extensions to the application."""
    mongo.init_app(app)


def register_blueprints(app: Flask) -> None:
    """Attach feature blueprints."""
    from .auth.routes import auth_bp
    from .dashboard.routes import dashboard_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)


def configure_logging(app: Flask) -> None:
    """Reduce noisy logs in demo environments."""
    app.logger.setLevel(app.config.get("LOG_LEVEL", "INFO"))
