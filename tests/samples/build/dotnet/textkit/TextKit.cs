using System;
using System.Text;

namespace Dexscope.TextKit
{
    /// <summary>String helpers.</summary>
    public static class Text
    {
        /// <summary>value padded on the left with fill to width characters.</summary>
        public static string PadLeft(string value, int width, char fill)
        {
            var output = new StringBuilder(width);
            for (int i = value.Length; i < width; i++)
            {
                output.Append(fill);
            }
            return output.Append(value).ToString();
        }

        /// <summary>value with its characters in reverse order.</summary>
        public static string Reverse(string value)
        {
            char[] chars = value.ToCharArray();
            for (int i = 0, j = chars.Length - 1; i < j; i++, j--)
            {
                char held = chars[i];
                chars[i] = chars[j];
                chars[j] = held;
            }
            return new string(chars);
        }

        /// <summary>How many of value's characters are ASCII vowels.</summary>
        public static int CountVowels(string value)
        {
            int count = 0;
            foreach (char c in value)
            {
                switch (char.ToLowerInvariant(c))
                {
                    case 'a':
                    case 'e':
                    case 'i':
                    case 'o':
                    case 'u':
                        count++;
                        break;
                }
            }
            return count;
        }

        /// <summary>value's ASCII letters shifted by shift places in the alphabet.</summary>
        public static string Shift(string value, int shift)
        {
            int by = ((shift % 26) + 26) % 26;
            var output = new StringBuilder(value.Length);
            foreach (char c in value)
            {
                if (c >= 'a' && c <= 'z')
                {
                    output.Append((char)('a' + (c - 'a' + by) % 26));
                }
                else if (c >= 'A' && c <= 'Z')
                {
                    output.Append((char)('A' + (c - 'A' + by) % 26));
                }
                else
                {
                    output.Append(c);
                }
            }
            return output.ToString();
        }
    }

    /// <summary>Checksums over bytes.</summary>
    public static class Checksums
    {
        private const int ModAdler = 65521;

        /// <summary>The Adler-32 checksum of data.</summary>
        public static uint Adler32(byte[] data)
        {
            uint a = 1;
            uint b = 0;
            foreach (byte value in data)
            {
                a = (a + value) % ModAdler;
                b = (b + a) % ModAdler;
            }
            return (b << 16) | a;
        }

        /// <summary>The CRC-8 (polynomial 0x07) of data.</summary>
        public static byte Crc8(byte[] data)
        {
            int crc = 0;
            foreach (byte value in data)
            {
                crc ^= value;
                for (int bit = 0; bit < 8; bit++)
                {
                    crc = (crc & 0x80) != 0 ? ((crc << 1) ^ 0x07) & 0xff : (crc << 1) & 0xff;
                }
            }
            return (byte)crc;
        }
    }

    /// <summary>A fixed-capacity ring of ints that drops its oldest value when full.</summary>
    public sealed class IntRing
    {
        private readonly int[] values;
        private int head;
        private int size;

        /// <summary>An empty ring holding at most capacity values.</summary>
        public IntRing(int capacity)
        {
            if (capacity <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(capacity));
            }
            values = new int[capacity];
        }

        /// <summary>How many values the ring holds.</summary>
        public int Count => size;

        /// <summary>Adds value, dropping the oldest value when the ring is full.</summary>
        public void Push(int value)
        {
            values[(head + size) % values.Length] = value;
            if (size == values.Length)
            {
                head = (head + 1) % values.Length;
            }
            else
            {
                size++;
            }
        }

        /// <summary>The sum of the values the ring holds.</summary>
        public long Sum()
        {
            long total = 0;
            for (int i = 0; i < size; i++)
            {
                total += values[(head + i) % values.Length];
            }
            return total;
        }
    }

    /// <summary>Escapes text for a JSON string literal.</summary>
    public static class Escaper
    {
        /// <summary>value as the body of a JSON string literal.</summary>
        public static string Json(string value)
        {
            var output = new StringBuilder(value.Length + 8);
            foreach (char c in value)
            {
                switch (c)
                {
                    case '"':
                        output.Append("\\\"");
                        break;
                    case '\\':
                        output.Append("\\\\");
                        break;
                    case '\n':
                        output.Append("\\n");
                        break;
                    case '\t':
                        output.Append("\\t");
                        break;
                    default:
                        if (c < 0x20)
                        {
                            output.Append("\\u").Append(((int)c).ToString("x4"));
                        }
                        else
                        {
                            output.Append(c);
                        }
                        break;
                }
            }
            return output.ToString();
        }
    }

    /// <summary>Roman numerals. The application does not use this class.</summary>
    public static class Roman
    {
        private static readonly int[] Values = { 1000, 900, 500, 400, 100, 90, 50, 40, 10, 9, 5, 4, 1 };
        private static readonly string[] Symbols = { "M", "CM", "D", "CD", "C", "XC", "L", "XL", "X", "IX", "V", "IV", "I" };

        /// <summary>value (1 to 3999) as a Roman numeral.</summary>
        public static string Of(int value)
        {
            if (value < 1 || value > 3999)
            {
                throw new ArgumentOutOfRangeException(nameof(value));
            }
            var output = new StringBuilder();
            int left = value;
            for (int i = 0; i < Values.Length; i++)
            {
                while (left >= Values[i])
                {
                    output.Append(Symbols[i]);
                    left -= Values[i];
                }
            }
            return output.ToString();
        }
    }
}
