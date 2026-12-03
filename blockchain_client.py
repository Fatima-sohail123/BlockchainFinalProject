"""
TicketChain client / wallet (adapted from the class blockchain client).

Generates RSA wallets, signs ticket transactions and creates signed entry codes.
Run it separately from the node:  python blockchain_client.py -p 8000
"""
import binascii
import json
from collections import OrderedDict
from time import time

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from flask import Flask, jsonify, render_template, request

TX_TYPES = ['CREATE_EVENT', 'BUY_TICKET', 'LIST_TICKET', 'BUY_LISTED', 'CHECKIN']
CODE_WINDOW_SECONDS = 30


def sign_message(private_key_hex, message):
    private_key = RSA.import_key(binascii.unhexlify(private_key_hex))
    h = SHA256.new(message.encode('utf8'))
    return binascii.hexlify(pkcs1_15.new(private_key).sign(h)).decode('ascii')


class Transaction:
    def __init__(self, tx_type, sender_public_key, sender_private_key, item, amount, details):
        self.type = tx_type
        self.sender_public_key = sender_public_key
        self.sender_private_key = sender_private_key
        self.item = item
        self.amount = amount
        self.details = details
        self.timestamp = str(time())
    def to_dict(self):
        # Same field names as the node's TX_FIELDS
        return OrderedDict({
            'type': self.type,
            'sender_public_key': self.sender_public_key,
            'item': self.item,
            'amount': self.amount,
            'details': self.details,
            'timestamp': self.timestamp,
        })

    def sign_transaction(self):
        # The node rebuilds this exact text to verify the signature
        return sign_message(self.sender_private_key, json.dumps(self.to_dict(), sort_keys=True))


# initialize the client
app = Flask(__name__)

@app.route('/')
def index():
    return render_template('./index.html')


@app.route('/make/transaction')
def make_transactions():
    return render_template('./make_transaction.html')


@app.route('/entry/code')
def entry_code_page():
    return render_template('./entry_code.html')


@app.route('/view/tickets')
def view_tickets():
    return render_template('./view_tickets.html')


@app.route('/wallet/new')
def new_wallet():
    private_key = RSA.generate(2048)
    public_key = private_key.publickey()
    return jsonify({
        'private_key': binascii.hexlify(private_key.export_key(format='DER')).decode('ascii'),
        'public_key': binascii.hexlify(public_key.export_key(format='DER')).decode('ascii'),
    }), 200

@app.route('/generate/transaction', methods=['POST'])
def generate_transaction():
    f = request.form
    try:
        if f['type'] not in TX_TYPES:
            raise ValueError('Choose a transaction type')
        transaction = Transaction(f['type'], f['sender_public_key'].strip(), f['sender_private_key'].strip(),
                                  f['item'].strip(), f['amount'].strip(), f.get('details', ''))
        return jsonify({'transaction': transaction.to_dict(), 'signature': transaction.sign_transaction()}), 200
    except (KeyError, ValueError, TypeError):
        return jsonify({'message': 'Could not sign. Check that the private key and the fields are correct'}), 400

@app.route('/generate/entry_code', methods=['POST'])
def generate_entry_code():
    """A short-lived code: the ticket owner signs the ticket id plus the current 30-second window."""
    f = request.form
    try:
        window = int(time() // CODE_WINDOW_SECONDS)
        ticket_id = f['ticket_id'].strip()
        signature = sign_message(f['sender_private_key'].strip(), f"ENTRY|{ticket_id}|{window}")
        return jsonify({'ticket_id': ticket_id, 'window': window, 'signature': signature}), 200
    except (KeyError, ValueError, TypeError):
        return jsonify({'message': 'Could not sign. Check the private key and ticket id'}), 400

if __name__ == '__main__':
    from argparse import ArgumentParser

    parser = ArgumentParser()
    parser.add_argument('-p', '--port', default=8000, type=int, help='port')
    args = parser.parse_args()
    app.run(host='127.0.0.1', port=args.port, debug=True)
