"""TicketChain wallet, adapted from the class client."""
from flask import Flask,request,jsonify,render_template
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15
from uuid import uuid4
from time import time
import json

app=Flask(__name__)
def sign(key,obj):
    return pkcs1_15.new(RSA.import_key(bytes.fromhex(key))).sign(SHA256.new(json.dumps(obj,sort_keys=True,separators=(',',':')).encode())).hex()

@app.route('/')
def index(): return render_template('index.html')

@app.route('/wallet/new')
def wallet():
    key=RSA.generate(2048)
    return jsonify(private_key=key.export_key(format='DER').hex(),public_key=key.publickey().export_key(format='DER').hex())

@app.route('/generate/transaction',methods=['POST'])
def transaction():
    try:
        data=request.get_json(); tx={k:data[k] for k in ('type','sender_public_key','item','amount','details')}; tx['id']=uuid4().hex
        return jsonify(transaction=tx,signature=sign(data['private_key'],tx))
    except (ValueError,KeyError,TypeError) as e: return jsonify(message=str(e)),400

@app.route('/entry/code',methods=['POST'])
def entry():
    try:
        data=request.get_json(); payload=dict(ticket=data['ticket'],owner=data['sender_public_key'],window=int(time()//30)); return jsonify(payload=payload,signature=sign(data['private_key'],payload))
    except (ValueError,KeyError,TypeError) as e: return jsonify(message=str(e)),400
if __name__=='__main__':
    from argparse import ArgumentParser
    p=ArgumentParser(); p.add_argument('-p',type=int,default=8000); app.run(host='127.0.0.1',port=p.parse_args().p)
