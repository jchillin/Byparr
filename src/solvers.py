from __future__ import annotations

import asyncio
import logging
import urllib.parse as urlparse
from abc import ABC, abstractmethod
from enum import Enum

from anticaptchaofficial.hcaptchaproxyless import hCaptchaProxyless
from anticaptchaofficial.recaptchav2proxyless import recaptchaV2Proxyless
from anticaptchaofficial.turnstileproxyless import turnstileProxyless
from playwright.async_api import Page
from playwright_captcha import CaptchaType, ClickSolver, FrameworkType

from src.consts import ANTICAPTCHA_KEY, MAX_ATTEMPTS

logger = logging.getLogger("uvicorn.error")


class BaseSolverAdapter(ABC):
    """Abstract Base Class for Captcha Solver Adapters."""

    def __init__(self, page: Page):
        self.page = page

    @abstractmethod
    async def solve(self, page: Page, timeout: float) -> None:
        """
        Solves the captcha on the page.

        Args:
            page: The Playwright Page instance.
            timeout: Maximum timeout in seconds to solve the captcha.
        """
        pass

    async def __aenter__(self) -> BaseSolverAdapter:
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        pass


class ClickSolverAdapter(BaseSolverAdapter):
    """Solver Adapter wrapping playwright-captcha's local ClickSolver."""

    def __init__(self, page: Page):
        super().__init__(page)
        self.solver: ClickSolver | None = None

    async def __aenter__(self) -> ClickSolverAdapter:
        self.solver = ClickSolver(
            framework=FrameworkType.CAMOUFOX,
            page=self.page,
            max_attempts=MAX_ATTEMPTS,
            attempt_delay=1,
        )
        await self.solver.__aenter__()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        if self.solver:
            await self.solver.__aexit__(exc_type, exc_val, exc_tb)

    async def solve(self, page: Page, timeout: float) -> None:
        if not self.solver:
            raise RuntimeError(
                "ClickSolverAdapter must be used as an async context manager"
            )

        # Use the underlying solve_captcha method
        await asyncio.wait_for(
            self.solver.solve_captcha(  # pyright: ignore[reportUnknownMemberType,reportUnknownArgumentType]
                captcha_container=page,
                captcha_type=CaptchaType.CLOUDFLARE_INTERSTITIAL,
                wait_checkbox_attempts=1,
                wait_checkbox_delay=0.5,
            ),
            timeout=timeout,
        )


class CaptchaPlatform(str, Enum):
    TURNSTILE = "turnstile"
    RECAPTCHA_V2 = "recaptcha_v2"
    HCAPTCHA = "hcaptcha"


async def detect_captcha(page: Page) -> tuple[CaptchaPlatform, str] | tuple[None, None]:
    """Detect which captcha platform is on the page and extract its sitekey."""
    # 1. Look for Cloudflare Turnstile
    try:
        element = await page.wait_for_selector(
            ".cf-turnstile, [data-sitekey]", timeout=2000
        )
        if element:
            sitekey = await element.get_attribute("data-sitekey")
            is_turnstile = False
            classes = await element.get_attribute("class") or ""
            if "cf-turnstile" in classes:
                is_turnstile = True

            if not is_turnstile:
                for frame in page.frames:
                    if "challenges.cloudflare.com" in frame.url:
                        is_turnstile = True
                        break

            if is_turnstile and sitekey:
                return CaptchaPlatform.TURNSTILE, sitekey
    except Exception:
        pass

    # 2. Look for Google reCAPTCHA v2
    try:
        element = await page.wait_for_selector(".g-recaptcha", timeout=2000)
        if element:
            sitekey = await element.get_attribute("data-sitekey")
            if sitekey:
                return CaptchaPlatform.RECAPTCHA_V2, sitekey
    except Exception:
        pass

    try:
        for frame in page.frames:
            if "google.com/recaptcha" in frame.url:
                parsed = urlparse.urlparse(frame.url)
                queries = urlparse.parse_qs(parsed.query)
                if "k" in queries:
                    return CaptchaPlatform.RECAPTCHA_V2, queries["k"][0]
    except Exception:
        pass

    # 3. Look for hCaptcha
    try:
        element = await page.wait_for_selector(".h-captcha", timeout=2000)
        if element:
            sitekey = await element.get_attribute("data-sitekey")
            if sitekey:
                return CaptchaPlatform.HCAPTCHA, sitekey
    except Exception:
        pass

    try:
        for frame in page.frames:
            if "hcaptcha.com" in frame.url:
                parsed = urlparse.urlparse(frame.url)
                queries = urlparse.parse_qs(parsed.query)
                if "k" in queries:
                    return CaptchaPlatform.HCAPTCHA, queries["k"][0]
    except Exception:
        pass

    # 4. Final fallback check inside active frames
    try:
        for frame in page.frames:
            parsed = urlparse.urlparse(frame.url)
            queries = urlparse.parse_qs(parsed.query)
            if "k" in queries:
                sitekey = queries["k"][0]
                if "challenges.cloudflare.com" in frame.url:
                    return CaptchaPlatform.TURNSTILE, sitekey
                elif "google.com/recaptcha" in frame.url:
                    return CaptchaPlatform.RECAPTCHA_V2, sitekey
                elif "hcaptcha.com" in frame.url:
                    return CaptchaPlatform.HCAPTCHA, sitekey
    except Exception:
        pass

    return None, None


class AntiCaptchaSolverAdapter(BaseSolverAdapter):
    """Solver Adapter integrating with the third-party Anti-Captcha API supporting Turnstile, reCAPTCHA, and hCaptcha."""

    def __init__(self, page: Page):
        super().__init__(page)
        if not ANTICAPTCHA_KEY:
            raise ValueError(
                "ANTICAPTCHA_KEY configuration missing for AntiCaptchaSolverAdapter"
            )

    async def solve(self, page: Page, timeout: float) -> None:
        logger.info("Scanning page to detect captcha platform...")
        platform, sitekey = await detect_captcha(page)

        if not platform or not sitekey:
            raise RuntimeError(
                "Failed to detect any supported captcha (Turnstile, reCAPTCHA, or hCaptcha) on page"
            )

        logger.info(
            f"Submitting challenge to Anti-Captcha ({platform.value}) for URL: {page.url} (sitekey: {sitekey})"
        )

        # Define solver runner
        def run_anticaptcha_solver(
            platform_type: CaptchaPlatform, url: str, key: str
        ) -> str:
            if platform_type == CaptchaPlatform.TURNSTILE:
                solver = turnstileProxyless()
            elif platform_type == CaptchaPlatform.RECAPTCHA_V2:
                solver = recaptchaV2Proxyless()
            elif platform_type == CaptchaPlatform.HCAPTCHA:
                solver = hCaptchaProxyless()
            else:
                raise ValueError(f"Unsupported captcha platform: {platform_type}")

            solver.set_key(ANTICAPTCHA_KEY)
            solver.set_website_url(url)
            solver.set_website_key(key)

            token = solver.solve_and_return_solution()
            if token == 0:
                raise RuntimeError(
                    f"Anti-Captcha failed with error: {solver.error_code}"
                )
            return token

        try:
            token = await asyncio.wait_for(
                asyncio.to_thread(run_anticaptcha_solver, platform, page.url, sitekey),
                timeout=timeout,
            )
        except asyncio.TimeoutError as e:
            raise asyncio.TimeoutError(
                "Timed out waiting for Anti-Captcha response"
            ) from e

        logger.info(
            f"Anti-Captcha returned token successfully. Injecting token for {platform.value}..."
        )

        # Inject solved token based on platform
        if platform == CaptchaPlatform.TURNSTILE:
            await page.evaluate(
                """
                (token) => {
                    const input = document.querySelector('[name="cf-turnstile-response"]') || 
                                  document.querySelector('[name="g-recaptcha-response"]');
                    if (input) {
                        input.value = token;
                        input.dispatchEvent(new Event('change', { bubbles: true }));
                        input.dispatchEvent(new Event('input', { bubbles: true }));
                    }
                    
                    try {
                        const forms = document.forms;
                        for (let form of forms) {
                            if (form.action && form.action.includes('turnstile')) {
                                form.submit();
                            }
                        }
                    } catch (e) {}
                }
                """,
                token,
            )
        elif platform == CaptchaPlatform.RECAPTCHA_V2:
            await page.evaluate(
                """
                (token) => {
                    const input = document.querySelector('[name="g-recaptcha-response"]');
                    if (input) {
                        input.value = token;
                        input.dispatchEvent(new Event('change', { bubbles: true }));
                        input.dispatchEvent(new Event('input', { bubbles: true }));
                    }
                    
                    // Trigger standard reCAPTCHA callbacks if registered
                    try {
                        if (window.___grecaptcha_cfg && window.___grecaptcha_cfg.clients) {
                            const clients = window.___grecaptcha_cfg.clients;
                            for (let i in clients) {
                                const client = clients[i];
                                for (let key in client) {
                                    if (client[key] && typeof client[key].callback === 'function') {
                                        client[key].callback(token);
                                    }
                                }
                            }
                        }
                    } catch (e) {}

                    // Submit forms associated with reCAPTCHA
                    try {
                        const forms = document.forms;
                        for (let form of forms) {
                            if (form.querySelector('[name="g-recaptcha-response"]')) {
                                form.submit();
                            }
                        }
                    } catch (e) {}
                }
                """,
                token,
            )
        elif platform == CaptchaPlatform.HCAPTCHA:
            await page.evaluate(
                """
                (token) => {
                    const input1 = document.querySelector('[name="h-captcha-response"]');
                    const input2 = document.querySelector('[name="g-recaptcha-response"]');
                    if (input1) {
                        input1.value = token;
                        input1.dispatchEvent(new Event('change', { bubbles: true }));
                    }
                    if (input2) {
                        input2.value = token;
                        input2.dispatchEvent(new Event('change', { bubbles: true }));
                    }
                    
                    // Trigger hcaptcha callback if registered
                    try {
                        if (window.hcaptcha) {
                            // In hcaptcha there are active callbacks or submit listeners
                        }
                    } catch (e) {}

                    // Submit forms containing h-captcha
                    try {
                        const forms = document.forms;
                        for (let form of forms) {
                            if (form.querySelector('[name="h-captcha-response"]')) {
                                form.submit();
                            }
                        }
                    } catch (e) {}
                }
                """,
                token,
            )


def get_solver(solver_type: str, page: Page) -> BaseSolverAdapter:
    """Factory function to instantiate Solver Adapters based on solver type configuration."""
    if solver_type == "click":
        return ClickSolverAdapter(page)
    elif solver_type == "anticaptcha":
        return AntiCaptchaSolverAdapter(page)
    else:
        raise ValueError(f"Unknown SOLVER_TYPE configuration: {solver_type}")
