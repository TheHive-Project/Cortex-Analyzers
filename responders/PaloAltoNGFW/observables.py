def get_observable(responder, observables, data_type):
    """Return the only observable of this type in a case or an alert

    With several of them we can't know which one is meant, and the others
    can be addresses that must not be blocked, so nothing is done.
    """
    source = responder.get_param('data._type')
    values = []
    for observable in observables or []:
        if observable.get('dataType') == data_type:
            value = str(observable.get('data')).replace('[', '').replace(']', '')
            if value not in values:
                values.append(value)
    if not values:
        responder.error('No {} observable in this {}'.format(data_type, source))
    if len(values) > 1:
        responder.error(
            '{} {} observables in this {} ({}). Nothing was done. '
            'Run the responder on the right observable.'.format(
                len(values), data_type, source, ', '.join(values[:10])))
    return values[0]
