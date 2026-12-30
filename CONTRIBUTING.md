# Contributing to LiveUX CaptchaBundle

Contributions are welcome. Before opening a pull request, please run the QA suite locally:

```bash
composer qa
```

This checks `composer.json` validity, PHP-CS-Fixer formatting, PHPStan level 10 static analysis, PHPUnit tests, and Node.js Stimulus controller tests.

## Guidelines

- Target PHP 8.3+ and Symfony 6.4, 7.4, and 8.1+.
- Keep `assets/styles/captcha.css` framework-agnostic (no hard dependency on Tailwind or Bootstrap).
- Add unit tests for every bug fix or new feature.
- Update both `README.md` (English) and `docs/tr/README.md` (Turkish) when adding configuration options or public APIs.
