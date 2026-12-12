using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public class WSRevampedKeyPair
    {
        private readonly byte[] _publicKey;
        private readonly byte[] _privateKey;

        public WSRevampedKeyPair(byte[] publicKey, byte[] privateKey)
        {
            _publicKey = publicKey;

            _privateKey = privateKey;
        }

        public WSRevampedKeyPair()
        {
            _publicKey = null;
            _privateKey = null;
        }

        public byte[] PublicKey
        {
            get { return _publicKey; }
        }

        public byte[] PrivateKey
        {
            get
            {
                return _privateKey;
            }
        }

        public void Clear()
        {
            if (CheckIsNull() == false)
            {
                SodiumSecureMemory.SecureClearBytes(_privateKey);
                SodiumSecureMemory.SecureClearBytes(_publicKey);
            }
        }

        public Boolean CheckIsNull()
        {
            return _publicKey == null || _privateKey == null;
        }
    }
}
