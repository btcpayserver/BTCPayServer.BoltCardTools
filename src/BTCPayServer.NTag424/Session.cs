using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using static BTCPayServer.NTag424.Helpers;

namespace BTCPayServer.NTag424;


public record Session(int KeyNo, AESKey Key, AESKey ENCKey, AESKey MACKey, byte[] TransactionId)
{
    public int Counter { get; set; }

    public byte[] EncryptCommand(byte[] data)
    {
        if (data.Length == 0)
            return data;
        data = PaddingForEnc(data);
        var iv = ENCKey.Encrypt(
            Concat(
                "A55A".HexToBytes(),
                TransactionId,
                UShortToBytesLE(Counter),
                "0000000000000000".HexToBytes()
            ), null, CipherMode.ECB
        );
        return ENCKey.Encrypt(data, iv);
    }

    internal static byte[] PaddingForEnc(byte[] data)
    {
        var len = data.Length;
        var paddingLen = 16 - (len % 16);
        var padded = new byte[len + paddingLen];
        Array.Copy(data, padded, len);
        padded[len] = 0x80;
        return padded;
    }


    public byte[] DecryptResponse(byte rc, byte[] data, CommMode commMode)
    {
        if (commMode is CommMode.Plain || data.Length == 0)
            return data;
        var mac = data[^8..];
        data = data[..^8];
        var expectedMac = this.GetMac(rc, data);
        if (!expectedMac.IsSame(mac))
            throw new UnexpectedResponseException("Invalid MAC");
        if (data.Length == 0 || commMode == CommMode.MAC)
            return data;
        var iv = ENCKey.Encrypt(
            Concat(
                "5AA5".HexToBytes(),
                TransactionId,
                UShortToBytesLE(Counter),
                "0000000000000000".HexToBytes()
            ), null, CipherMode.ECB
        );
        var decrypted = ENCKey.Decrypt(data, iv);
        var paddingStart = Array.LastIndexOf(decrypted, (byte)0x80);
        return decrypted[0..paddingStart];
    }

    public byte[] GetMac(byte ins, byte[]? data)
    {
        var macValue = Concat(
        new byte[] { ins },
        UShortToBytesLE(Counter),
        TransactionId,
        data ?? Array.Empty<byte>());
        var mac = MACKey.CMac(macValue);
        return Truncate(mac);
    }
}
