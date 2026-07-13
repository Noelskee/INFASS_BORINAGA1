using System.Security.Claims;
using INFASS_BORINAGA.Models;
using INFASS_BORINAGA.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace INFASS_BORINAGA.Controllers
{
    public class AccountController : Controller
    {
        private readonly UserStore _userStore;
        private readonly ILogger<AccountController> _logger;

        public AccountController(UserStore userStore, ILogger<AccountController> logger)
        {
            _userStore = userStore;
            _logger = logger;
        }

        [HttpGet]
        public IActionResult Register()
        {
            if (User.Identity?.IsAuthenticated == true)
                return RedirectToAction("Index", "Home");

            return View(new RegisterViewModel());
        }

        [HttpPost]
        [ValidateAntiForgeryToken] // INTEGRITY: rejects forged cross-site form submissions
        public IActionResult Register(RegisterViewModel model)
        {
            // INTEGRITY: reject the request outright if any field fails validation.
            if (!ModelState.IsValid)
                return View(model);

            try
            {
                if (_userStore.FindByUsername(model.Username) != null)
                {
                    ModelState.AddModelError(nameof(model.Username), "This username is already taken.");
                    return View(model);
                }

                if (_userStore.FindByEmail(model.Email) != null)
                {
                    ModelState.AddModelError(nameof(model.Email), "An account with this email already exists.");
                    return View(model);
                }

                // CONFIDENTIALITY: salt + hash the password — the plain text is never stored.
                var (hash, salt) = PasswordHasher.HashPassword(model.Password);

                var user = new User
                {
                    Name = model.Name,
                    Email = model.Email,
                    Gender = model.Gender,
                    Age = model.Age,
                    Address = model.Address,
                    Username = model.Username,
                    PasswordHash = hash,
                    PasswordSalt = salt,
                    CreatedAtUtc = DateTime.UtcNow
                };

                _userStore.Add(user);
                _logger.LogInformation("New account registered for username {Username}.", user.Username);

                TempData["SuccessMessage"] = "Account created successfully. Please sign in.";
                return RedirectToAction(nameof(Login));
            }
            catch (Exception ex)
            {
                // AVAILABILITY: an unexpected error is logged and handled gracefully instead
                // of letting the app crash or leaking a stack trace to the user.
                _logger.LogError(ex, "Error occurred while registering user {Username}.", model.Username);
                ModelState.AddModelError(string.Empty, "Something went wrong while creating your account. Please try again.");
                return View(model);
            }
        }

        [HttpGet]
        public IActionResult Login(string? returnUrl = null)
        {
            if (User.Identity?.IsAuthenticated == true)
                return RedirectToAction("Index", "Home");

            ViewData["ReturnUrl"] = returnUrl;
            return View(new LoginViewModel());
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(LoginViewModel model, string? returnUrl = null)
        {
            ViewData["ReturnUrl"] = returnUrl;

            if (!ModelState.IsValid)
                return View(model);

            try
            {
                var user = _userStore.FindByUsername(model.Username);

                // CONFIDENTIALITY/INTEGRITY: use one generic error for "no such user" and
                // "wrong password" so a request can't be used to enumerate valid usernames.
                if (user == null || !PasswordHasher.VerifyPassword(model.Password, user.PasswordHash, user.PasswordSalt))
                {
                    _logger.LogWarning("Failed login attempt for username {Username}.", model.Username);
                    ModelState.AddModelError(string.Empty, "Invalid username or password.");
                    return View(model);
                }

                var claims = new List<Claim>
                {
                    new(ClaimTypes.Name, user.Username),
                    new(ClaimTypes.GivenName, user.Name),
                    new(ClaimTypes.Email, user.Email)
                };

                var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
                var principal = new ClaimsPrincipal(identity);

                await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal, new AuthenticationProperties
                {
                    IsPersistent = model.RememberMe,
                    ExpiresUtc = DateTimeOffset.UtcNow.AddDays(model.RememberMe ? 14 : 1)
                });

                _logger.LogInformation("User {Username} logged in.", user.Username);

                if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
                    return Redirect(returnUrl);

                return RedirectToAction("Index", "Home");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error occurred during login for username {Username}.", model.Username);
                ModelState.AddModelError(string.Empty, "Something went wrong while signing in. Please try again.");
                return View(model);
            }
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [Authorize]
        public async Task<IActionResult> Logout()
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction("Index", "Home");
        }
    }
}
