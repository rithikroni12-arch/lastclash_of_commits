from app.security.pipeline import PipelineResult, run_security_pipeline


def intercept_tool_action(*args, **kwargs) -> PipelineResult:
    """Entry point alias that delegates all intercepted tool calls to the central security pipeline."""
    return run_security_pipeline(*args, **kwargs)
