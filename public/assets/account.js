(function () {
    var box = document.getElementById('totp-qr');
    if (box && window.QRCode) {
        new QRCode(box, {text: box.dataset.uri, width: 200, height: 200, correctLevel: QRCode.CorrectLevel.M});
    }
})();
