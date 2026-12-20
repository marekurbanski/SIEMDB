// Akcje zasilania: okno potwierdzenia. Akcje niszczące wymagają wpisania nazwy elementu.
$(function () {
    $(document).on('click', '.js-power-btn', function () {
        var $btn = $(this);
        var $modal = $($btn.closest('.power-buttons').data('power-modal'));
        if (!$modal.length) {
            return;
        }
        var needName = String($btn.data('need-name')) === '1';
        var forced = String($btn.data('forced')) === '1';
        var label = $btn.data('label');

        $modal.find('input[name="action"]').val($btn.data('action'));
        $modal.find('.js-power-title').text(label + ' - ' + T('potwierdzenie'));
        $modal.find('.js-power-action').text(label + (forced ? ' (akcja wymuszona)' : ''));
        $modal.find('.js-power-access').text($btn.data('access'));
        $modal.find('.js-power-command').text($btn.data('command'));
        $modal.find('.js-power-consequence').text($btn.data('consequence'));
        var warning = $btn.data('warning') || '';
        $modal.find('.js-power-warning').text(warning).prop('hidden', warning === '');
        $modal.find('.js-power-name-group').prop('hidden', !needName);
        $modal.find('.js-power-name').val('').prop('required', needName);
        $modal.find('.js-power-submit-label').text(label);
        $modal.find('.js-power-submit').prop('disabled', needName).data('need-name', needName);
        $modal.modal('show');
        if (needName) {
            $modal.one('shown.bs.modal', function () { $modal.find('.js-power-name').trigger('focus'); });
        }
    });

    $(document).on('input', '.js-power-name', function () {
        var $modal = $(this).closest('.power-modal');
        var matches = $.trim($(this).val()) === String($modal.data('element-name'));
        $modal.find('.js-power-submit').prop('disabled', !matches);
    });

    $(document).on('submit', '.power-modal form', function () {
        var $submit = $(this).find('.js-power-submit');
        // Blokada podwójnego kliknięcia; wartość przycisku nie jest potrzebna w POST.
        setTimeout(function () {
            $submit.prop('disabled', true).html('<i class="fas fa-spinner fa-spin mr-1"></i>' + TE('Wysyłam…'));
        }, 0);
    });
});
