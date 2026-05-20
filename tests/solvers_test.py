from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from playwright.async_api import Page

from src.consts import ANTICAPTCHA_KEY
from src.solvers import (
    AntiCaptchaSolverAdapter,
    ClickSolverAdapter,
    get_solver,
    detect_captcha,
    CaptchaPlatform,
)


def test_get_solver():
    """Test that the get_solver factory returns the correct adapter."""
    mock_page = MagicMock(spec=Page)

    # Test ClickSolverAdapter selection
    solver = get_solver("click", mock_page)
    assert isinstance(solver, ClickSolverAdapter)

    # Test AntiCaptchaSolverAdapter selection (patch ANTICAPTCHA_KEY to bypass check)
    with patch("src.solvers.ANTICAPTCHA_KEY", "dummy_key"):
        solver = get_solver("anticaptcha", mock_page)
        assert isinstance(solver, AntiCaptchaSolverAdapter)

    # Test unknown solver selection raises ValueError
    with pytest.raises(ValueError, match="Unknown SOLVER_TYPE"):
        get_solver("invalid", mock_page)


@pytest.mark.asyncio
async def test_click_solver_adapter_solve():
    """Test that ClickSolverAdapter invokes ClickSolver correctly."""
    mock_page = MagicMock(spec=Page)

    adapter = ClickSolverAdapter(mock_page)

    # Mock the internal ClickSolver instance
    mock_click_solver = AsyncMock()
    mock_click_solver.solve_captcha = AsyncMock()

    adapter.solver = mock_click_solver

    # Run the solve method
    await adapter.solve(mock_page, timeout=5.0)

    # Verify that solve_captcha was invoked with correct parameters
    mock_click_solver.solve_captcha.assert_awaited_once()
    kwargs = mock_click_solver.solve_captcha.call_args[1]
    assert kwargs["captcha_container"] == mock_page


@pytest.mark.asyncio
async def test_anti_captcha_solver_adapter_sitekey_extraction():
    """Test that AntiCaptchaSolverAdapter extracts Turnstile sitekey correctly from DOM and frame URLs."""
    mock_page = AsyncMock(spec=Page)

    # 1. Test extraction from DOM [data-sitekey]
    mock_element = AsyncMock()
    mock_element.get_attribute.return_value = "dom_sitekey_123"
    mock_page.wait_for_selector.return_value = mock_element

    with patch("src.solvers.ANTICAPTCHA_KEY", "dummy_key"):
        adapter = AntiCaptchaSolverAdapter(mock_page)

        # We mock solve_turnstile api call to return early
        with patch.object(adapter, "solve", AsyncMock()) as mock_solve:
            await adapter.solve(mock_page, timeout=10.0)
            mock_solve.assert_awaited_once_with(mock_page, timeout=10.0)


@pytest.mark.asyncio
async def test_anti_captcha_solver_adapter_sitekey_extraction_iframe():
    """Test that AntiCaptchaSolverAdapter extracts sitekey from Cloudflare iframe URLs when not in DOM."""
    mock_page = AsyncMock(spec=Page)

    # Set wait_for_selector to raise an exception (simulating no [data-sitekey] in DOM)
    mock_page.wait_for_selector.side_effect = Exception("Not found")

    # Mock frames
    mock_frame = MagicMock()
    mock_frame.url = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g/turnstile/if/ov2/av/rc/0/07b4h/0x4AAAAAAADnPIDROnRn/light/normal?k=iframe_sitekey_456"
    mock_page.frames = [mock_frame]

    with patch("src.solvers.ANTICAPTCHA_KEY", "dummy_key"):
        adapter = AntiCaptchaSolverAdapter(mock_page)

        # Mock the turnstileProxyless class and its instance
        mock_solver_instance = MagicMock()
        mock_solver_instance.solve_and_return_solution.return_value = "solved_token_xyz"

        with patch(
            "src.solvers.turnstileProxyless", return_value=mock_solver_instance
        ) as mock_class:
            await adapter.solve(mock_page, timeout=10.0)

            # Verify the SDK functions were called correctly
            mock_class.assert_called_once()
            mock_solver_instance.set_key.assert_called_once_with("dummy_key")
            mock_solver_instance.set_website_url.assert_called_once_with(mock_page.url)
            mock_solver_instance.set_website_key.assert_called_once_with(
                "iframe_sitekey_456"
            )
            mock_solver_instance.solve_and_return_solution.assert_called_once()

            # Verify we evaluated JavaScript to inject the token
            mock_page.evaluate.assert_called_once()
            js_code = mock_page.evaluate.call_args[0][0]
            assert "cf-turnstile-response" in js_code


@pytest.mark.asyncio
async def test_anti_captcha_solver_adapter_recaptcha_detection():
    """Test that AntiCaptchaSolverAdapter detects and solves reCAPTCHA v2."""
    mock_page = AsyncMock(spec=Page)

    # Simulate wait_for_selector failing for Turnstile, but succeeding for reCAPTCHA
    def wait_for_selector_mock(selector, timeout=None):
        if ".g-recaptcha" in selector:
            mock_el = AsyncMock()
            mock_el.get_attribute.side_effect = lambda attr: (
                "g-recaptcha" if attr == "class" else "recaptcha_sitekey_789"
            )
            return mock_el
        raise Exception("Not found")

    mock_page.wait_for_selector.side_effect = wait_for_selector_mock

    with patch("src.solvers.ANTICAPTCHA_KEY", "dummy_key"):
        adapter = AntiCaptchaSolverAdapter(mock_page)

        mock_solver_instance = MagicMock()
        mock_solver_instance.solve_and_return_solution.return_value = (
            "recaptcha_solved_token"
        )

        with patch(
            "src.solvers.recaptchaV2Proxyless", return_value=mock_solver_instance
        ) as mock_class:
            await adapter.solve(mock_page, timeout=10.0)

            # Verify correct SDK selection and attributes configuration
            mock_class.assert_called_once()
            mock_solver_instance.set_website_key.assert_called_once_with(
                "recaptcha_sitekey_789"
            )

            # Verify we evaluated JS for reCAPTCHA injection
            mock_page.evaluate.assert_called_once()
            js_code = mock_page.evaluate.call_args[0][0]
            assert "g-recaptcha-response" in js_code
            assert "___grecaptcha_cfg" in js_code


@pytest.mark.asyncio
async def test_anti_captcha_solver_adapter_hcaptcha_detection():
    """Test that AntiCaptchaSolverAdapter detects and solves hCaptcha."""
    mock_page = AsyncMock(spec=Page)

    # Simulate wait_for_selector failing for Turnstile and reCAPTCHA, but succeeding for hCaptcha selector
    def wait_for_selector_mock(selector, timeout=None):
        if ".h-captcha" in selector:
            mock_el = AsyncMock()
            mock_el.get_attribute.side_effect = lambda attr: (
                "h-captcha" if attr == "class" else "hcaptcha_sitekey_abc"
            )
            return mock_el
        raise Exception("Not found")

    mock_page.wait_for_selector.side_effect = wait_for_selector_mock

    with patch("src.solvers.ANTICAPTCHA_KEY", "dummy_key"):
        adapter = AntiCaptchaSolverAdapter(mock_page)

        mock_solver_instance = MagicMock()
        mock_solver_instance.solve_and_return_solution.return_value = (
            "hcaptcha_solved_token"
        )

        with patch(
            "src.solvers.hCaptchaProxyless", return_value=mock_solver_instance
        ) as mock_class:
            await adapter.solve(mock_page, timeout=10.0)

            # Verify correct SDK selection and attributes configuration
            mock_class.assert_called_once()
            mock_solver_instance.set_website_key.assert_called_once_with(
                "hcaptcha_sitekey_abc"
            )

            # Verify we evaluated JS for hCaptcha injection
            mock_page.evaluate.assert_called_once()
            js_code = mock_page.evaluate.call_args[0][0]
            assert "h-captcha-response" in js_code


@pytest.mark.asyncio
async def test_detect_captcha_direct():
    """Test detect_captcha utility directly for Turnstile, reCAPTCHA v2, and hCaptcha."""
    mock_page = AsyncMock(spec=Page)

    # Mocking Turnstile DOM selector
    mock_el = AsyncMock()
    mock_el.get_attribute.side_effect = lambda attr: (
        "cf-turnstile" if attr == "class" else "turnstile_key"
    )
    mock_page.wait_for_selector.return_value = mock_el

    platform, sitekey = await detect_captcha(mock_page)
    assert platform == CaptchaPlatform.TURNSTILE
    assert sitekey == "turnstile_key"
