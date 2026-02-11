namespace BTCPayServer.NTag424;

public record NtagResponse(byte[] Data, ushort sw1sw2)
{
    public NtagResponse(byte[] resp) : this(resp, 0)
    {
        var received = resp.Length;
        this.sw1sw2 = (ushort)(resp[received - 2] << 8 | resp[received - 1]);
        this.Data = resp[..(received - 2)];
    }

    internal NtagResponse Decode(Session currentSession, CommMode commMode)
    {
        return this with
        {
            Data = currentSession.DecryptResponse((byte)sw1sw2, Data, commMode)
        };
    }
}
