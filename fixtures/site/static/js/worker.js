self.onmessage = function () {
  fetch('/api/worker/ping?source=webworker');
};
