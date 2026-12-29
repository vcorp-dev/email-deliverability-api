export class BadRequestError extends Error {
  constructor(message) {
    super(message);
    this.name = 'BadRequestError';
    this.statusCode = 400;
    this.code = 'bad_request';
  }
}

export class PaymentRequiredError extends Error {
  constructor(message = 'Pay-per-event charge limit reached') {
    super(message);
    this.name = 'PaymentRequiredError';
    this.statusCode = 402;
    this.code = 'payment_required';
  }
}
