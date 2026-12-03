from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from time import time
from uuid import uuid4
import json, hashlib, requests
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15
from threading import RLock

MINING_DIFFICULTY = 2

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'))

def verify(key, message, signature):
    try:
        pkcs1_15.new(RSA.import_key(bytes.fromhex(key))).verify(SHA256.new(canonical(message).encode()), bytes.fromhex(signature))
        return True
    except (ValueError, TypeError, IndexError):
        return False

class Blockchain:
    def __init__(self):
        self.transactions = []
        self.chain = []
        self.nodes = set()
        self.lock = RLock()
        self.create_block(0, '00', timestamp=0)

    @staticmethod
    def hash(block):
        return hashlib.sha256(canonical(block).encode()).hexdigest()

    @staticmethod
    def valid_proof(transactions, last_hash, nonce):
        return hashlib.sha256(canonical([transactions,last_hash,nonce]).encode()).hexdigest().startswith('0'*MINING_DIFFICULTY)

    def proof_of_work(self):
        nonce = 0
        while not self.valid_proof(self.transactions,self.hash(self.chain[-1]),nonce):
            nonce += 1
        return nonce

    def create_block(self, nonce, previous_hash, timestamp=None):
        block = dict(block_number=len(self.chain)+1,timestamp=time() if timestamp is None else timestamp,transactions=self.transactions,nonce=nonce,previous_hash=previous_hash)
        self.chain.append(block)
        self.transactions = []
        return block

    def state(self, chain=None, pending=False):
        events, tickets, seen = {}, {}, set()
        for block in (self.chain if chain is None else chain):
            for record in block['transactions']:
                self.apply(record,events,tickets,seen,block['timestamp'])
        if pending:
            for record in self.transactions:
                self.apply(record,events,tickets,seen,record['accepted_at'])
        return events,tickets,seen

    def apply(self, record, events, tickets, seen, timestamp):
        tx = record['transaction']; sig = record['signature']
        kind, owner, item, amount, details = (tx[k] for k in ('type','sender_public_key','item','amount','details'))
        if not verify(owner,tx,sig): raise ValueError('Invalid signature')
        if tx['id'] in seen: raise ValueError('Duplicate transaction')
        if type(amount) is not int or amount < 0: raise ValueError('Use nonnegative integer cents')
        if kind == 'CREATE_EVENT':
            if item in events or amount <= 0: raise ValueError('Invalid or duplicate event')
            cap, royalty, quantity = details['cap'],details['royalty'],details['quantity']
            if any(type(v) is not int for v in (cap,royalty,quantity)) or cap < amount or not 0 <= royalty <= 100 or not 1 <= quantity <= 1000: raise ValueError('Invalid event rules')
            events[item] = dict(name=details['name'],organizer=owner,price=amount,cap=cap,royalty=royalty,quantity=quantity,sold=0,royalties=0)
        elif kind == 'BUY_TICKET':
            event = events[item]; tid = tx['id']
            if event['sold'] >= event['quantity'] or amount != event['price']: raise ValueError('Sold out or incorrect price')
            tickets[tid] = dict(event=item,owner=owner,listed=None,used=False)
            event['sold'] += 1
        else:
            ticket = tickets[item]; event = events[ticket['event']]
            if ticket['used']: raise ValueError('Ticket already used')
            if kind == 'LIST_TICKET':
                if ticket['owner'] != owner or not 0 < amount <= event['cap']: raise ValueError('Not owner or resale exceeds cap')
                ticket['listed'] = amount
            elif kind == 'BUY_LISTED':
                if ticket['listed'] is None or amount != ticket['listed'] or ticket['owner'] == owner: raise ValueError('Invalid resale purchase')
                royalty = amount * event['royalty'] // 100
                event['royalties'] += royalty
                ticket.update(owner=owner,listed=None)
            elif kind == 'CHECKIN':
                code = details['code']; payload = code['payload']
                if owner != ticket['owner'] or payload['ticket'] != item or payload['owner'] != owner or not verify(owner,payload,code['signature']): raise ValueError('Invalid entry code or owner')
                # Check freshness against recorded acceptance time; mining may happen later.
                if abs(timestamp-record['accepted_at']) > 120 or not 0 <= int(record['accepted_at']//30)-payload['window'] <= 1: raise ValueError('Expired entry code')
                ticket.update(used=True,listed=None)
            else: raise ValueError('Unknown transaction type')
        seen.add(tx['id'])

    def submit_transaction(self, tx, signature):
        with self.lock:
            record = dict(transaction=tx,signature=signature,accepted_at=time())
            self.apply(record,*self.state(pending=True),record['accepted_at'])
            self.transactions.append(record)
            return len(self.chain)+1

    def valid_chain(self, chain):
        try:
            if not chain or chain[0] != self.chain[0]: return False
            for prev,block in zip(chain,chain[1:]):
                if block['block_number'] != prev['block_number']+1 or block['previous_hash'] != self.hash(prev) or not self.valid_proof(block['transactions'],block['previous_hash'],block['nonce']): return False
            self.state(chain)
            return True
        except (ValueError,KeyError,TypeError,IndexError): return False