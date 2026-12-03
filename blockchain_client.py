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
