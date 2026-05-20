from __future__ import annotations

import asyncio
import logging
import urllib.parse as urlparse
from abc import ABC, abstractmethod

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
            raise RuntimeError("ClickSolverAdapter must be used as an async context manager")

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


class AntiCaptchaSolverAdapter(BaseSolverAdapter):
    """Solver Adapter integrating with the third-party Anti-Captcha API."""

    def __init__(self, page: Page):
        super().__init__(page)
        if not ANTICAPTCHA_KEY:
            raise ValueError("ANTICAPTCHA_KEY configuration missing for AntiCaptchaSolverAdapter")

    async def solve(self, page: Page, timeout: float) -> None:
        logger.info("Extracting Turnstile sitekey for Anti-Captcha...")
        
        # 1. Extract sitekey from DOM or Iframe URLs
        sitekey = None
        try:
            element = await page.wait_for_selector("[data-sitekey]", timeout=5000)
            if element:
                sitekey = await element.get_attribute("data-sitekey")
        except Exception:
            pass

        if not sitekey:
            for frame in page.frames:
                if "challenges.cloudflare.com" in frame.url:
                    parsed = urlparse.urlparse(frame.url)
                    queries = urlparse.parse_qs(parsed.query)
                    if "k" in queries:
                        sitekey = queries["k"][0]
                        break

        if not sitekey:
            raise RuntimeError("Failed to detect Turnstile sitekey on page")

        logger.info(f"Submitting challenge to Anti-Captcha for URL: {page.url} (sitekey: {sitekey})")

        # 2. Run the synchronous library client inside a worker thread
        def run_anticaptcha_solver(url: str, key: str) -> str:
            solver = turnstileProxyless()
            solver.set_key(ANTICAPTCHA_KEY)
            solver.set_website_url(url)
            solver.set_website_key(key)
            
            token = solver.solve_and_return_solution()
            if token == 0:
                raise RuntimeError(f"Anti-Captcha failed with error: {solver.error_code}")
            return token

        try:
            token = await asyncio.wait_for(
                asyncio.to_thread(run_anticaptcha_solver, page.url, sitekey),
                timeout=timeout,
            )
        except asyncio.TimeoutError as e:
            raise asyncio.TimeoutError("Timed out waiting for Anti-Captcha response") from e

        logger.info("Anti-Captcha returned token successfully. Injecting token...")
        
        # 3. Inject token back into DOM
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
                
                // Attempt automatic form submission if Turnstile wrapper is present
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


def get_solver(solver_type: str, page: Page) -> BaseSolverAdapter:
    """Factory function to instantiate Solver Adapters based on solver type configuration."""
    if solver_type == "click":
        return ClickSolverAdapter(page)
    elif solver_type == "anticaptcha":
        return AntiCaptchaSolverAdapter(page)
    else:
        raise ValueError(f"Unknown SOLVER_TYPE configuration: {solver_type}")
