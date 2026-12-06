// Lynx Gaze website: copy buttons for the install commands. Progressive
// enhancement only; the page works without JavaScript.
(function () {
  "use strict";
  if (!navigator.clipboard) { return; }
  document.querySelectorAll(".code").forEach(function (block) {
    var code = block.querySelector("code");
    var button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    button.textContent = "Copy";
    button.setAttribute("aria-label", "Copy these commands");
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(code.textContent).then(function () {
        button.textContent = "Copied";
        setTimeout(function () { button.textContent = "Copy"; }, 1800);
      }, function () { button.textContent = "Select and copy"; });
    });
    block.appendChild(button);
  });
}());
