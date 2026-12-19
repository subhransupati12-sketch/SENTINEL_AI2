from backend.config import Settings


def build_google_chat_model(settings: Settings, **model_options):
    """Build Gemini using only the Gemini Developer API key."""
    kwargs = {"model": settings.gemini_model, **model_options}
    if not settings.gemini_api_key:
        raise ValueError("Configure GEMINI_API_KEY to enable AI suggestions")
    kwargs["api_key"] = settings.gemini_api_key.get_secret_value()
    from langchain_google_genai import ChatGoogleGenerativeAI

    return ChatGoogleGenerativeAI(**kwargs), "gemini-api"
