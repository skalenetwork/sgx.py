#    -*- coding: utf-8 -*-
#
#     This file is part of sgx.py
#
#     Copyright (C) 2019 SKALE Labs
#
#     sgx.py is free software: you can redistribute it and/or modify
#     it under the terms of the GNU Affero General Public License as published
#     by the Free Software Foundation, either version 3 of the License, or
#     (at your option) any later version.
#
#     sgx.py is distributed in the hope that it will be useful,
#     but WITHOUT ANY WARRANTY; without even the implied warranty of
#     MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#     GNU Affero General Public License for more details.
#
#     You should have received a copy of the GNU Affero General Public License
#     along with sgx.py.  If not, see <https://www.gnu.org/licenses/>.

import logging
from enum import Enum
from urllib.parse import urlparse

from sgx.certificates import IssuedCertificatesInfo, load_local_certificate
from sgx.constants import SGX_RESPONSE_TIMEOUT
from sgx.http import certificate_exists, send_request
from sgx.options import ServerOptions
from sgx.utils import SgxError

logger = logging.getLogger(__name__)

METHOD_NOT_FOUND = -32601


class SgxServerError(SgxError):
    pass


class SgxMethodNotFoundError(SgxServerError):
    """The server does not implement the method, e.g. an sgxwallet older than 1.10.4."""


class DkgPolyStatus(Enum):
    FAIL = 0
    NEW_GENERATED = 1
    PREEXISTING = 2


class SgxRPCHandler:
    def __init__(
        self, sgx_endpoint, path_to_cert, allow_registration=True, timeout=SGX_RESPONSE_TIMEOUT
    ):
        self.sgx_endpoint = check_provider(sgx_endpoint)
        self.path_to_cert = path_to_cert
        self.allow_registration = allow_registration
        self.timeout = timeout
        if allow_registration and path_to_cert and not certificate_exists(path_to_cert):
            self.get_server_status()

    def ecdsa_sign(self, key_name, transaction_hash):
        params = dict()
        params['base'] = 10
        params['keyName'] = key_name
        params['messageHash'] = transaction_hash
        response = self.__send_request('ecdsaSignMessageHash', params)
        signature = response['result']
        vrs = (signature['signature_v'], signature['signature_r'], signature['signature_s'])
        return vrs

    def generate_key(self):
        params = dict()
        response = self.__send_request("generateECDSAKey", params)
        key_name = response['result']['keyName']
        public_key = response['result']['publicKey']
        return (key_name, public_key)

    def get_public_key(self, keyName):
        params = dict()
        params['keyName'] = keyName
        response = self.__send_request("getPublicECDSAKey", params)
        publicKey = response['result']['publicKey']
        return publicKey

    def generate_dkg_poly(self, poly_name, t):
        if self.is_poly_exist(poly_name):
            return DkgPolyStatus.PREEXISTING
        params = dict()
        params['polyName'] = poly_name
        params['t'] = t
        response = self.__send_request("generateDKGPoly", params)
        if response['result']['status'] == 0:
            return DkgPolyStatus.NEW_GENERATED
        else:
            return DkgPolyStatus.FAIL

    def generate_dkg_poly_v3(self, poly_name, previous_bls_private_key_name, t):
        if self.is_poly_exist(poly_name):
            return DkgPolyStatus.PREEXISTING
        params = dict()
        params['polyName'] = poly_name
        params['previousBLSPrivateKeyName'] = previous_bls_private_key_name
        params['t'] = t
        response = self.__send_request("generateDKGPoly", params)
        if response['result']['status'] == 0:
            return DkgPolyStatus.NEW_GENERATED
        else:
            return DkgPolyStatus.FAIL

    def get_verification_vector(self, poly_name, n, t):
        params = dict()
        params['polyName'] = poly_name
        params['n'] = n
        params['t'] = t
        response = self.__send_request("getVerificationVector", params)
        verification_vector = response['result']['verificationVector']
        return verification_vector

    def get_secret_key_contribution(self, poly_name, public_keys, n, t):
        params = dict()
        params['polyName'] = poly_name
        params['n'] = n
        params['t'] = t
        params['publicKeys'] = public_keys
        response = self.__send_request("getSecretShare", params)
        secret_key_contribution = response['result']['secretShare']
        return secret_key_contribution

    def get_secret_key_contribution_v2(self, poly_name, public_keys, n, t):
        params = dict()
        params['polyName'] = poly_name
        params['n'] = n
        params['t'] = t
        params['publicKeys'] = public_keys
        response = self.__send_request("getSecretShareV2", params)
        secret_key_contribution = response['result']['secretShare']
        return secret_key_contribution

    def get_server_status(self):
        response = self.__send_request("getServerStatus")
        return response['result']['status']

    def get_server_version(self):
        response = self.__send_request("getServerVersion")
        return response['result']['version']

    def get_server_options(self):
        response = self.__send_request('getServerOptions')
        return ServerOptions.from_result(response['result'])

    def get_issued_certificates_info(self):
        response = self.__send_request('getIssuedCertificatesInfo')
        return IssuedCertificatesInfo.from_result(response['result'])

    def check_local_certificate(self, expected_number=None):
        certificate = load_local_certificate(self.path_to_cert)
        # Never registers: a new certificate would replace the one being checked
        response = self.__send_request('getIssuedCertificatesInfo', allow_registration=False)
        info = IssuedCertificatesInfo.from_result(response['result'])
        return info.check(certificate, expected_number)

    def verify_secret_share(self, public_shares, eth_key_name, secret_share, n, t, index):
        params = dict()
        params['publicShares'] = public_shares
        params['ethKeyName'] = eth_key_name
        params['secretShare'] = secret_share
        params['n'] = n
        params['t'] = t
        params['index'] = index
        response = self.__send_request("dkgVerification", params)
        result = response['result']
        return result['result']

    def verify_secret_share_v2(self, public_shares, eth_key_name, secret_share, n, t, index):
        params = dict()
        params['publicShares'] = public_shares
        params['ethKeyName'] = eth_key_name
        params['secretShare'] = secret_share
        params['n'] = n
        params['t'] = t
        params['index'] = index
        response = self.__send_request("dkgVerificationV2", params)
        result = response['result']
        return result['result']

    def create_bls_private_key(self, poly_name, bls_key_name, eth_key_name, secret_shares, n, t):
        params = dict()
        params['polyName'] = poly_name
        params['blsKeyName'] = bls_key_name
        params['ethKeyName'] = eth_key_name
        params['secretShare'] = secret_shares
        params['n'] = n
        params['t'] = t
        response = self.__send_request("createBLSPrivateKey", params)
        return response['result']['status'] == 0

    def create_bls_private_key_v2(self, poly_name, bls_key_name, eth_key_name, secret_shares, n, t):
        params = dict()
        params['polyName'] = poly_name
        params['blsKeyName'] = bls_key_name
        params['ethKeyName'] = eth_key_name
        params['secretShare'] = secret_shares
        params['n'] = n
        params['t'] = t
        response = self.__send_request("createBLSPrivateKeyV2", params)
        return response['result']['status'] == 0

    def create_bls_private_key_v3(
        self, poly_name, bls_key_name, eth_key_name, secret_contributions, n, t
    ):
        params = dict()
        # polyName is optional in V3 - new nodes joining the network do not pass it
        if poly_name:
            params['polyName'] = poly_name

        params['blsKeyName'] = bls_key_name
        params['ethKeyName'] = eth_key_name
        params['secretContributions'] = secret_contributions
        params['n'] = n
        params['t'] = t
        response = self.__send_request("createBLSPrivateKeyV3", params)
        return response['result']['status'] == 0

    def get_bls_public_key(self, bls_key_name):
        params = dict()
        params["blsKeyName"] = bls_key_name
        response = self.__send_request("getBLSPublicKeyShare", params)
        return response['result']['blsPublicKeyShare']

    def complaint_response(self, poly_name, n, t, idx):
        params = dict()
        params['polyName'] = poly_name
        params['n'] = n
        params['t'] = t
        params['ind'] = idx
        response = self.__send_request("complaintResponse", params)
        return (response['result']['share*G2'], response['result']['dhKey'],
                response['result']['verificationVectorMult']
                )

    def mult_g2(self, to_mult):
        params = dict()
        params['x'] = to_mult
        response = self.__send_request("multG2", params)
        return response['result']['x*G2']

    def import_bls_private_key(self, key_share_name, key_share):
        params = dict()
        params['keyShareName'] = key_share_name
        params['keyShare'] = key_share
        response = self.__send_request("importBLSKeyShare", params)
        encrypted_key = response["result"]['encryptedKeyShare']
        return encrypted_key

    def import_ecdsa_private_key(self, key_name, key):
        params = dict()
        params['keyName'] = key_name
        params['key'] = key
        response = self.__send_request("importECDSAKey", params)
        public_key = response["result"]['publicKey']
        return public_key

    def is_poly_exist(self, poly_name):
        params = dict()
        params['polyName'] = poly_name
        response = self.__send_request("isPolyExists", params)
        is_exists = response["result"]["IsExist"]
        return is_exists

    def delete_bls_key(self, bls_key_name):
        params = dict()
        params['blsKeyName'] = bls_key_name
        response = self.__send_request("deleteBlsKey", params)
        result = response["result"]["deleted"]

        return result

    def calculate_all_bls_public_keys(self, verification_vectors, t, n):
        params = dict()
        params['t'] = t
        params['n'] = n
        params['publicShares'] = verification_vectors
        response = self.__send_request("calculateAllBLSPublicKeys", params)
        result = response["result"]["publicKeys"]

        return result

    def bls_sign(self, bls_key_name, message_hash, t, n):
        params = dict()
        params['keyShareName'] = bls_key_name
        params['messageHash'] = message_hash
        params['t'] = t
        params['n'] = n
        response = self.__send_request("blsSignMessageHash", params)
        result = response["result"]["signatureShare"]

        return result

    def __send_request(self, method, params=None, allow_registration=True):
        registration = self.allow_registration and allow_registration
        response = send_request(
            self.sgx_endpoint, method, params, self.path_to_cert, registration, self.timeout
        )
        error = response.get('error')
        if error is not None:
            if error.get('code') == METHOD_NOT_FOUND:
                raise SgxMethodNotFoundError(error['message'])
            raise SgxServerError(error['message'])
        if response['result']['status']:
            raise SgxServerError(response['result']['errorMessage'])
        return response


def check_provider(endpoint):
    scheme = urlparse(endpoint).scheme
    if scheme == 'http':
        logger.warning(f'Insecure endpoint: {endpoint}')
    if scheme == 'https' or scheme == 'http':
        return endpoint
    raise SgxServerError(
        'Wrong sgx endpoint. Supported schemes: http/https'
    )
