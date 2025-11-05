document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form[data-loading]").forEach((form) => {
    form.addEventListener("submit", () => {
      const submit = form.querySelector('[type="submit"]');
      if (!submit) return;
      submit.dataset.originalText = submit.innerHTML;
      submit.disabled = true;
      submit.innerHTML = '<span class="loader"><span class="loader__spinner"></span>Processing...</span>';
    });
  });
});
