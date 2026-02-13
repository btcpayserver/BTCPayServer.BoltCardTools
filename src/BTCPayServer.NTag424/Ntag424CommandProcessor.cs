using System;
using System.Security.Cryptography;
using NdefLibrary.Ndef;
using static BTCPayServer.NTag424.Helpers;

namespace BTCPayServer.NTag424;

public class Ntag424CommandProcessor
{
    /// <summary>
    /// New session
    /// </summary>
    public Ntag424CommandProcessor()
    {
    }

    /// <summary>
    /// Existing session with session keys
    /// </summary>
    public Ntag424CommandProcessor(int keyNo, AESKey key, AESKey encKey, AESKey macKey, byte[] tid, int sessionCounter)
    {
        CurrentSession = new Session(keyNo, key, encKey, macKey, tid)
        {
            Counter = sessionCounter
        };
    }

    public Session? CurrentSession { get; private set; }

    public NTagCommand GetIsoSelectFileCommand(ISOLevel level)
    {
        return EncodeCommandData(NtagCommands.ISOSelectFile with
        {
            P1 = 0x04,
            P2 = 0x00,
            Data = (level switch
            {
                ISOLevel.PICC => "d2760000850100",
                ISOLevel.Application => "d2760000850101",
                _ => throw new ArgumentException(nameof(level))
            }).HexToBytes()
        });
    }

    public NtagResponse DecodeGetIsoSelectFileResponse(byte[] rawResponse)
    {
        return DecodeResponseData(NtagCommands.ISOSelectFile, rawResponse);
    }

    public NTagCommand GetAuthenticateEV2NonFirstPart1Command(int keyNo, AESKey key)
    {
        return GetAuthenticateEV2Part1Command(keyNo, key, false);
    }

    public NTagCommand GetAuthenticateEV2FirstPart1Command(int keyNo, AESKey key)
    {
        return GetAuthenticateEV2Part1Command(keyNo, key, true);
    }

    NTagCommand GetAuthenticateEV2Part1Command(int keyNo, AESKey key, bool first)
    {
        int sessionCounter;
        if (first)
        {
            sessionCounter = 0;
        }
        else
        {
            if (CurrentSession is null)
                throw new InvalidOperationException("Authentication required for AuthenticateEV2NonFirst");
            sessionCounter = CurrentSession.Counter;
        }

        if (first)
        {
            return EncodeCommandData(NtagCommands.AuthenticateEV2FirstPart1 with
            {
                Data = $"{(byte)keyNo:x2}03000000".HexToBytes()
            });
        }
        else
        {
            return EncodeCommandData(NtagCommands.AuthenticateEV2NonFirstPart1 with
            {
                Data = new byte[] { (byte)keyNo }
            });
        }
    }

    public AuthenticateEV2Part2CmdOutput GetAuthenticateEV2NonFirstPart2Command(int keyNo, AESKey key, byte[] rawPart1Response)
    {
        return GetAuthenticateEV2Part2Command(keyNo, key, false, rawPart1Response);
    }

    public AuthenticateEV2Part2CmdOutput GetAuthenticateEV2FirstPart2Command(int keyNo, AESKey key, byte[] rawPart1Response)
    {
        return GetAuthenticateEV2Part2Command(keyNo, key, true, rawPart1Response);
    }

    AuthenticateEV2Part2CmdOutput GetAuthenticateEV2Part2Command(int keyNo, AESKey key, bool first, byte[] rawPart1Response)
    {
        var resp = DecodeResponseData(NtagCommands.AuthenticateEV2FirstPart1, rawPart1Response);
        key ??= AESKey.Default;
        int sessionCounter;
        if (first)
        {
            sessionCounter = 0;
        }
        else
        {
            if (CurrentSession is null)
                throw new InvalidOperationException("Authentication required for AuthenticateEV2NonFirst");
            sessionCounter = CurrentSession.Counter;
        }
        
        var rndB = key.Decrypt(resp.Data);
        var rndBp = RotateLeft(rndB);
        var rndA = RandomNumberGenerator.GetBytes(16);
        var encRnd = key.Encrypt(Concat(rndA, rndBp));
        var secondPart = first ? NtagCommands.AuthenticateEV2FirstPart2 : NtagCommands.AuthenticateEV2NonFirstPart2;

        var part2Cmd = EncodeCommandData(secondPart with
        {
            Data = encRnd
        });
        return new AuthenticateEV2Part2CmdOutput(part2Cmd, rndA, rndB);
    }

    public void DecodeAuthenticateEV2FirstPart2Response(int keyNo, AESKey key, byte[] rndA, byte[] rndB, byte[] response)
    {
        DecodeAuthenticateEV2Part2Response(keyNo, key, true, rndA, rndB, response);
    }

    public void DecodeAuthenticateEV2NonFirstPart2Response(int keyNo, AESKey key, byte[] rndA, byte[] rndB, byte[] response)
    {
        DecodeAuthenticateEV2Part2Response(keyNo, key, false, rndA, rndB, response);
    }

    void DecodeAuthenticateEV2Part2Response(int keyNo, AESKey key, bool first, byte[] rndA, byte[] rndB, byte[] rawResponse)
    {
        var resp = DecodeResponseData(NtagCommands.AuthenticateEV2FirstPart2, rawResponse);
        int sessionCounter;
        if (first)
        {
            sessionCounter = 0;
        }
        else
        {
            if (CurrentSession is null)
                throw new InvalidOperationException("Authentication required for AuthenticateEV2NonFirst");
            sessionCounter = CurrentSession.Counter;
        }

        var data = key.Decrypt(resp.Data);
        var rndAp = RotateLeft(rndA);
        byte[] tid;
        byte[] actualRndAp;
        if (first)
        {
            tid = data[0..4];
            actualRndAp = data[4..20];
        }
        else
        {
            tid = CurrentSession!.TransactionId;
            actualRndAp = data[0..16];
        }
        if (!rndAp.IsSame(actualRndAp))
            throw new UnexpectedResponseException("Invalid RndAp response");
        var rndMix = Concat(
                    rndA[0..2],
                    XOR(rndA[2..8], rndB[0..6]),
                    rndB[6..16],
                    rndA[8..16]);
        var encKey = key.Derive(Concat(
            "A55A00010080".HexToBytes(),
            rndMix));
        var macKey = key.Derive(Concat(
            "5AA500010080".HexToBytes(),
            rndMix));
        var session = new Session(keyNo, key, encKey, macKey, tid)
        {
            Counter = sessionCounter
        };
        CurrentSession = session;
    }

    private NTagCommand EncodeCommandData(NTagCommand command)
    {
        CommMode commandMode;
        if (command.CommMode is CommMode m)
        {
            commandMode = m;
        }
        else
        {
            commandMode = CurrentSession is null ? CommMode.Plain : CommMode.Full;
            command = command with
            {
                CommMode = commandMode
            };
        }
        if (commandMode is not CommMode.Plain)
        {
            if (CurrentSession is null)
                throw new InvalidOperationException("Authentication required");
            command = command.Encode(CurrentSession);
        }
        if (CurrentSession is not null)
            CurrentSession.Counter++;

        return command;
    }

    private NtagResponse DecodeResponseData(NTagCommand command, byte[] response)
    {
        var resp = new NtagResponse(response);
        CommMode commandMode;
        if (command.CommMode is CommMode m)
        {
            commandMode = m;
        }
        else
        {
            commandMode = CurrentSession is null ? CommMode.Plain : CommMode.Full;
            command = command with
            {
                CommMode = commandMode
            };
        }
        
        command.ThrowIfUnexpected(resp);
        if (commandMode is not CommMode.Plain && CurrentSession is not null)
        {
            resp = resp.Decode(CurrentSession, commandMode);
        }
        return resp;
    }

    public NTagCommand GetCardUIDCommand()
    {
        return EncodeCommandData(NtagCommands.GetCardUID);
    }

    public NTagCommand GetTTStatusCommand()
    {
        return EncodeCommandData(NtagCommands.GetTTStatus);
    }

    public NtagResponse DecodeGetTTStatusResponse(byte[] rawResponse)
    {
        return DecodeResponseData(NtagCommands.GetTTStatus, rawResponse);
    }
}
