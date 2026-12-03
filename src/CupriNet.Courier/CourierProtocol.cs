using System.Security.Cryptography;
using CupriNet.Alembic;
using CupriNet.Codex;
using CupriNet.Marks;

namespace CupriNet.Courier;

internal enum CourierVerb : byte { Hello = 1, Reserve, Reserved, Request, Notify, Answer, Result, KeepAlive }
internal enum CourierStatus : byte { Ok, Refused, Busy, Unavailable }

internal sealed record CourierFrame(CourierVerb Verb, byte[]? Handle = null, byte[]? Key = null,
    byte[]? Signature = null, byte[]? Attempt = null, CourierDescription? Description = null,
    byte[]? Tribute = null, CourierStatus Status = CourierStatus.Ok, byte Difficulty = 0);

internal static class CourierProtocol
{
    public const ushort Stream = 6;
    public const int HandleSize = 32;
    public const int AttemptSize = 16;
    public const int MaxFrameBytes = CourierDescription.MaxEncodedBytes + 256;

    public static byte[] Handle(ReadOnlySpan<byte> key)
        => CupriNet.Abstractions.ShortDigest.Of(Subject("cuprinet/courier/handle/v1", key));

    public static byte[] ReservationSubject(ReadOnlySpan<byte> handshakeHash, ReadOnlySpan<byte> handle)
        => Subject("cuprinet/courier/reserve/v1", handshakeHash, handle);

    /// <summary>What a target's Tribute is ground over: this connection and the handle it is asking to hold.</summary>
    public static byte[] ReserveTributeSubject(ReadOnlySpan<byte> handshakeHash, ReadOnlySpan<byte> handle)
        => Subject("cuprinet/courier/reserve-tribute/v1", handshakeHash, handle);

    public static byte[] RequestSubject(ReadOnlySpan<byte> handshakeHash, ReadOnlySpan<byte> handle,
        CourierDescription description)
        => Subject("cuprinet/courier/request/v1", handshakeHash, handle, SHA384.HashData(description.Encode()));

    private static byte[] Subject(string domain, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b = default,
        ReadOnlySpan<byte> c = default)
    {
        var w = new CodexWriter();
        w.WriteString(domain);
        w.WriteBytes(a);
        w.WriteBytes(b);
        w.WriteBytes(c);
        return w.ToArray();
    }

    public static byte[] Encode(CourierFrame frame)
    {
        var w = new CodexWriter();
        w.WriteByte((byte)frame.Verb);
        w.WriteByte(checked((byte)CupriMarks.Supported(CupriMarks.Courier).Max));
        switch (frame.Verb)
        {
            case CourierVerb.Hello: w.WriteByte(frame.Difficulty); break;
            case CourierVerb.Reserve:
                w.WriteBytes(frame.Handle!); w.WriteBytes(frame.Key!); w.WriteBytes(frame.Signature!);
                w.WriteBytes(frame.Tribute ?? []); break;
            case CourierVerb.Reserved: w.WriteByte((byte)frame.Status); break;
            case CourierVerb.Request:
                w.WriteBytes(frame.Handle!); w.WriteBytes(frame.Description!.Encode()); w.WriteBytes(frame.Tribute!); break;
            case CourierVerb.Notify:
                w.WriteBytes(frame.Attempt!); w.WriteBytes(frame.Description!.Encode()); break;
            case CourierVerb.Answer:
                w.WriteBytes(frame.Attempt!); WriteAnswer(w, frame); break;
            case CourierVerb.Result: WriteAnswer(w, frame); break;
            case CourierVerb.KeepAlive: break;
            default: throw new CodexFormatException("Unknown Courier verb.");
        }
        var wire = w.ToArray();
        _ = Decode(wire);
        return wire;
    }

    private static void WriteAnswer(CodexWriter w, CourierFrame frame)
    {
        w.WriteByte((byte)frame.Status);
        if (frame.Status == CourierStatus.Ok) w.WriteBytes(frame.Description!.Encode());
    }

    public static CourierFrame Decode(ReadOnlySpan<byte> wire)
    {
        if (wire.Length > MaxFrameBytes) throw new CodexFormatException("Courier frame is too large.");
        var r = new CodexReader(wire);
        var verb = (CourierVerb)r.ReadByte();
        if (!CupriMarks.Accepts(CupriMarks.Courier, r.ReadByte()))
            throw new CodexFormatException("Unsupported Courier version.");
        var frame = verb switch
        {
            CourierVerb.Hello => new(verb, Difficulty: r.ReadByte()),
            CourierVerb.Reserve => new(verb, Handle: Fixed(ref r, HandleSize), Key: Bounded(ref r, SealLimits.MaxPublicKeyBytes), Signature: Bounded(ref r, SealLimits.MaxSignatureBytes), Tribute: Bounded(ref r, 64)),
            CourierVerb.Reserved => new(verb, Status: Status(ref r)),
            CourierVerb.Request => new(verb, Handle: Fixed(ref r, HandleSize), Description: CourierDescription.Decode(r.ReadBytes()), Tribute: Bounded(ref r, 64)),
            CourierVerb.Notify => new(verb, Attempt: Fixed(ref r, AttemptSize), Description: CourierDescription.Decode(r.ReadBytes())),
            CourierVerb.Answer => ReadAnswer(ref r, verb, Fixed(ref r, AttemptSize)),
            CourierVerb.Result => ReadAnswer(ref r, verb, null),
            CourierVerb.KeepAlive => new CourierFrame(verb),
            _ => throw new CodexFormatException("Unknown Courier verb."),
        };
        if (!r.End || frame.Difficulty > 24) throw new CodexFormatException("Invalid Courier frame.");
        return frame;
    }

    private static CourierFrame ReadAnswer(ref CodexReader r, CourierVerb verb, byte[]? attempt)
    {
        var status = Status(ref r);
        return new(verb, Attempt: attempt, Status: status,
            Description: status == CourierStatus.Ok ? CourierDescription.Decode(r.ReadBytes()) : null);
    }

    private static CourierStatus Status(ref CodexReader r)
    {
        var value = (CourierStatus)r.ReadByte();
        return value is >= CourierStatus.Ok and <= CourierStatus.Unavailable ? value
            : throw new CodexFormatException("Invalid Courier status.");
    }

    private static byte[] Fixed(ref CodexReader r, int length)
    {
        var value = r.ReadBytes();
        return value.Length == length ? value.ToArray() : throw new CodexFormatException("Invalid Courier field size.");
    }

    private static byte[] Bounded(ref CodexReader r, int maximum)
    {
        var value = r.ReadBytes();
        return value.Length <= maximum ? value.ToArray() : throw new CodexFormatException("Courier field is too large.");
    }
}
