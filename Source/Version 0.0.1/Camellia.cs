using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class Camellia
    {
        public enum KeySize 
        {
            Camellia128bits = 1,
            Camellia192bits = 2,
            Camellia256bits = 3
        }

        public static IntPtr AssignKeyAndIV(Byte[] Key, Byte[] IV, KeySize keySize = KeySize.Camellia256bits, Boolean ClearKey=false) 
        {
            int CamelliaStructSize = CamelliaLibrary.wc_CamelliaGetStructSize();

            Boolean IsEmptyCamelliaObj = true;
            IntPtr CamelliaObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyCamelliaObj, CamelliaStructSize);

            if (!IsEmptyCamelliaObj) 
            {
                if(Key!=null && IV != null) 
                {
                    if(IV.Length != 16) 
                    {
                        throw new ArgumentException("Error: IV must be 16 bytes in length");
                    }
                    if (keySize == KeySize.Camellia128bits)
                    {
                        if(Key.Length != 16) 
                        {
                            throw new ArgumentException("Error: Key must be 16 bytes in length");
                        }
                    }
                    else if (keySize == KeySize.Camellia192bits)
                    {
                        if (Key.Length != 24)
                        {
                            throw new ArgumentException("Error: Key must be 24 bytes in length");
                        }
                    }
                    else 
                    {
                        if (Key.Length != 32)
                        {
                            throw new ArgumentException("Error: Key must be 32 bytes in length");
                        }
                    }
                    int result = CamelliaLibrary.wc_CamelliaInitWithPtr(CamelliaObj, Key, Key.Length, IV);
                    if (result != 0) 
                    {
                        throw new Exception("Error: WolfSSL not able to initialize camellia object with given params");
                    }
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(CamelliaObj);
                    if (ClearKey) 
                    {
                        SodiumSecureMemory.SecureClearBytes(Key);
                    }
                    return CamelliaObj;
                }
                else 
                {
                    return IntPtr.Zero;
                }
            }
            else 
            {
                return IntPtr.Zero;
            }
        }

        public static IntPtr AssignKeyAndIV(IntPtr Key, Byte[] IV, KeySize keySize = KeySize.Camellia256bits, Boolean ClearKey=false)
        {
            int CamelliaStructSize = CamelliaLibrary.wc_CamelliaGetStructSize();

            Boolean IsEmptyCamelliaObj = true;
            IntPtr CamelliaObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyCamelliaObj, CamelliaStructSize);

            if (!IsEmptyCamelliaObj)
            {
                if (Key != IntPtr.Zero && IV != null)
                {
                    int KeyLength = 0;
                    if (IV.Length != 16)
                    {
                        throw new ArgumentException("Error: IV must be 16 bytes in length");
                    }
                    if (keySize == KeySize.Camellia128bits)
                    {
                        KeyLength = 16;
                    }
                    else if (keySize == KeySize.Camellia192bits)
                    {
                        KeyLength = 24;
                    }
                    else
                    {
                        KeyLength = 32;
                    }
                    SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(Key);
                    int result;
                    try { result = CamelliaLibrary.wc_CamelliaInitWithPtr(CamelliaObj, Key, KeyLength, IV); }
                    finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Key); }
                    if (result != 0)
                    {
                        throw new Exception("Error: WolfSSL not able to initialize camellia object with given params");
                    }
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(CamelliaObj);
                    if (ClearKey) 
                    {
                        SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Key);
                        SodiumGuardedHeapAllocation.Sodium_Free(Key);
                    }
                    return CamelliaObj;
                }
                else
                {
                    return IntPtr.Zero;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static Byte[] DirectEncrypt(IntPtr CamelliaObj, Byte[] Message) 
        {
            if(CamelliaObj == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: CamelliaObj must not be null/empty");
            }
            if (Message == null)
            {
                throw new ArgumentException("Error: Message must not be null/empty");
            }
            if (Message.Length != 16) 
            {
                throw new ArgumentException("Error: Message size must be 16 bytes in length");
            }

            Byte[] CipherText = new Byte[Message.Length];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(CamelliaObj);
            int result = CamelliaLibrary.wc_CamelliaEncryptDirect(CamelliaObj, CipherText, Message);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(CamelliaObj);

            if(result != 0) 
            {
                throw new Exception("Error: Camellia unable to encrypt plaintext directly..");
            }

            return CipherText;
        }

        public static Byte[] DirectDecrypt(IntPtr CamelliaObj, Byte[] CipherText)
        {
            if (CamelliaObj == IntPtr.Zero)
            {
                throw new ArgumentException("Error: CamelliaObj must not be null/empty");
            }
            if (CipherText == null)
            {
                throw new ArgumentException("Error: Cipher Text must not be null/empty");
            }
            if (CipherText.Length != 16)
            {
                throw new ArgumentException("Error: Cipher text size must be 16 bytes in length");
            }

            Byte[] Message = new Byte[CipherText.Length];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(CamelliaObj);
            int result = CamelliaLibrary.wc_CamelliaDecryptDirect(CamelliaObj, Message, CipherText);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(CamelliaObj);

            if (result != 0)
            {
                throw new Exception("Error: Camellia unable to encrypt plaintext directly..");
            }

            return Message;
        }

        public static Byte[] CBCEncrypt(IntPtr CamelliaObj, Byte[] Message)
        {
            if (CamelliaObj == IntPtr.Zero)
            {
                throw new ArgumentException("Error: CamelliaObj must not be null/empty");
            }
            if (Message == null)
            {
                throw new ArgumentException("Error: Message must not be null/empty");
            }
            if (Message.Length % 16 !=0)
            {
                throw new ArgumentException("Error: Message size must be multiple of 16 bytes");
            }
            if(Message.LongLength > (long)UInt32.MaxValue) 
            {
                throw new ArgumentException("Error: Message size must not exceed " + UInt32.MaxValue + " bytes");
            }

            Byte[] CipherText = new Byte[Message.LongLength];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(CamelliaObj);
            int result = CamelliaLibrary.wc_CamelliaCbcEncrypt(CamelliaObj, CipherText, Message, (UInt32)Message.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(CamelliaObj);

            if (result != 0)
            {
                throw new Exception("Error: Camellia unable to encrypt plaintext directly..");
            }

            return CipherText;
        }

        public static Byte[] CBCDecrypt(IntPtr CamelliaObj, Byte[] CipherText)
        {
            if (CamelliaObj == IntPtr.Zero)
            {
                throw new ArgumentException("Error: CamelliaObj must not be null/empty");
            }
            if (CipherText == null)
            {
                throw new ArgumentException("Error: Cipher Text must not be null/empty");
            }
            if (CipherText.Length % 16 != 0)
            {
                throw new ArgumentException("Error: Cipher text size must be multiples of 16 bytes");
            }
            if (CipherText.LongLength > (long)UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Cipher text size must not exceed " + UInt32.MaxValue + " bytes");
            }

            Byte[] Message = new Byte[CipherText.LongLength];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(CamelliaObj);
            int result = CamelliaLibrary.wc_CamelliaCbcDecrypt(CamelliaObj, Message, CipherText, (UInt32)CipherText.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(CamelliaObj);

            if (result != 0)
            {
                throw new Exception("Error: Camellia unable to encrypt plaintext directly..");
            }

            return Message;
        }

        public static void FreeAndClearCamObject(IntPtr CamObject) 
        {
            if(CamObject == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: CamObject must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(CamObject);
            CamelliaLibrary.wc_CamelliaFree(CamObject);
            SodiumGuardedHeapAllocation.Sodium_Free(CamObject);
        }
    }
}
