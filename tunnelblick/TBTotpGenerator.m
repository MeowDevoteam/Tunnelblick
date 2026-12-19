/*
 * TBTotpGenerator — RFC 6238 TOTP generator implementation
 */

#import "TBTotpGenerator.h"
#import <CommonCrypto/CommonHMAC.h>
#include <math.h>

static NSString * normalizedBase32Secret(NSString * secret)
{
    return [[secret uppercaseString] stringByReplacingOccurrencesOfString: @" " withString: @""];
}

@implementation TBTotpGenerator

+ (NSString *) parseOtpauthURI: (NSString *) uri
{
    return [self parametersFromOtpauthURI: uri][@"secret"];
}

+ (NSDictionary *) parametersFromOtpauthURI: (NSString *) uri
{
    if (  [uri length] == 0  ) {
        return nil;
    }

    NSString * trimmed = [uri stringByTrimmingCharactersInSet: [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSURL * url = [NSURL URLWithString: trimmed];
    if (  ! url  ) {
        return nil;
    }

    NSString * scheme = [[url scheme] lowercaseString];
    NSString * host = [[url host] lowercaseString];
    if (   ! [scheme isEqualToString: @"otpauth"]
        || ! [host isEqualToString: @"totp"]
        || [url user]
        || [url password]
        || [url port]  ) {
        return nil;
    }

    NSURLComponents * components = [NSURLComponents componentsWithURL: url resolvingAgainstBaseURL: NO];
    if (  ! components  ) {
        return nil;
    }
    NSString * secret = nil;
    NSString * algorithm = @"SHA1";
    BOOL foundAlgorithm = NO;
    for ( NSURLQueryItem * item in [components queryItems]  ) {
        NSString * name = [[item name] lowercaseString];
        NSString * value = [item value];
        if (  ! value  ) {
            return nil;
        }
        if (  [name isEqualToString: @"secret"]  ) {
            if (  secret || ! [self isValidBase32Secret: value]  ) {
                return nil;
            }
            secret = normalizedBase32Secret(value);
        } else if (  [name isEqualToString: @"algorithm"]  ) {
            if (  foundAlgorithm
                || (  [value caseInsensitiveCompare: @"SHA1"] != NSOrderedSame
                   && [value caseInsensitiveCompare: @"SHA256"] != NSOrderedSame  )  ) {
                return nil;
            }
            algorithm = [value uppercaseString];
            foundAlgorithm = YES;
        } else if (  [name isEqualToString: @"digits"]  ) {
            if (  ! [value isEqualToString: @"6"]  ) {
                return nil;
            }
        } else if (  [name isEqualToString: @"period"]  ) {
            if (  ! [value isEqualToString: @"30"]  ) {
                return nil;
            }
        } else if (  ! [name isEqualToString: @"issuer"]  ) {
            return nil;
        }
    }

    return secret ? @{@"secret": secret, @"algorithm": algorithm} : nil;
}

+ (BOOL) isValidBase32Secret: (NSString *) secret
{
    if (  [secret length] == 0  ) {
        return NO;
    }

    NSString * upperSecret = normalizedBase32Secret(secret);
    NSUInteger dataLength = 0;
    BOOL paddingStarted = NO;
    NSUInteger paddingLength = 0;
    unichar lastSymbol = 0;
    for (  NSUInteger i = 0; i < [upperSecret length]; i++  ) {
        unichar c = [upperSecret characterAtIndex: i];
        if (  c == '='  ) {
            paddingStarted = YES;
            paddingLength++;
        } else if (  c >= 'A' && c <= 'Z'  ) {
            if (  paddingStarted  ) {
                return NO;
            }
            dataLength++;
            lastSymbol = c;
        } else if (  c >= '2' && c <= '7'  ) {
            if (  paddingStarted  ) {
                return NO;
            }
            dataLength++;
            lastSymbol = c;
        } else {
            return NO;
        }
    }

    NSUInteger remainder = dataLength % 8;
    NSUInteger expectedPadding = ( remainder == 2 ? 6
                                  : remainder == 4 ? 4
                                  : remainder == 5 ? 3
                                  : remainder == 7 ? 1
                                  : remainder == 0 ? 0
                                  : NSUIntegerMax );
    NSUInteger unusedBits = ( dataLength * 5 ) % 8;
    unsigned int lastValue = 0;
    if (  dataLength  ) {
        lastValue = ( lastSymbol >= 'A' && lastSymbol <= 'Z'
                     ? lastSymbol - 'A'
                     : lastSymbol - '2' + 26 );
    }
    return (  dataLength > 0
           && expectedPadding != NSUIntegerMax
           && ( ! unusedBits || ! ( lastValue & ((1U << unusedBits) - 1U) ) )
           && ( paddingLength == 0 || paddingLength == expectedPadding )  );
}

+ (NSData *) decodeBase32Secret: (NSString *) base32Secret
{
    if (  ! [self isValidBase32Secret: base32Secret]  ) {
        return nil;
    }

    static char decodeTable[256];
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        memset(decodeTable, 0xFF, sizeof(decodeTable));
        const char * alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        for (  int i = 0; alphabet[i] != '\0'; i++  ) {
            decodeTable[(unsigned char) alphabet[i]] = (char) i;
        }
    });

    NSString * cleaned = [normalizedBase32Secret(base32Secret)
                          stringByReplacingOccurrencesOfString: @"=" withString: @""];

    const char * chars = [cleaned UTF8String];
    if (  ! chars  ) {
        return nil;
    }

    size_t inputLen = strlen(chars);
    size_t outputLen = (inputLen * 5) / 8;
    NSMutableData * output = [NSMutableData dataWithLength: outputLen];
    if (  outputLen == 0  ) {
        return nil;
    }

    unsigned char * bytes = [output mutableBytes];
    unsigned int buffer = 0;
    int bitsLeft = 0;
    size_t outIndex = 0;

    for (  size_t i = 0; i < inputLen; i++  ) {
        unsigned char value = decodeTable[(unsigned char) chars[i]];
        if (  value == 0xFF  ) {
            return nil;
        }
        buffer = (buffer << 5) | value;
        bitsLeft += 5;
        if (  bitsLeft >= 8  ) {
            bytes[outIndex++] = (unsigned char) ((buffer >> (bitsLeft - 8)) & 0xFF);
            bitsLeft -= 8;
        }
    }

    [output setLength: outIndex];
    if (  bitsLeft && ( buffer & ((1U << bitsLeft) - 1U) )  ) {
        return nil;
    }
    return output;
}

+ (NSString *) generateCodeWithSecret: (NSString *) base32Secret
{
    return [self generateCodeWithSecret: base32Secret digits: 6 period: 30];
}

+ (NSString *) generateCodeWithSecret: (NSString *) base32Secret
                               digits: (NSUInteger) digits
                               period: (NSUInteger) period
{
    return [self generateCodeWithSecret: base32Secret digits: digits period: period
                                atTime: [[NSDate date] timeIntervalSince1970]];
}

+ (NSString *) generateCodeWithSecret: (NSString *) base32Secret
                              digits: (NSUInteger) digits
                              period: (NSUInteger) period
                              atTime: (NSTimeInterval) timestamp
{
    return [self generateCodeWithSecret: base32Secret algorithm: @"SHA1"
                                  digits: digits period: period atTime: timestamp];
}

+ (NSString *) generateCodeWithSecret: (NSString *) base32Secret
                            algorithm: (NSString *) algorithm
                               digits: (NSUInteger) digits
                               period: (NSUInteger) period
                               atTime: (NSTimeInterval) timestamp
{
    if (  [algorithm length] == 0  ) {
        return nil;
    }

    NSData * keyData = [self decodeBase32Secret: base32Secret];
    if (  ! keyData  ) {
        return nil;
    }

    CCHmacAlgorithm hmacAlgorithm;
    size_t hmacLength;
    if (  [algorithm caseInsensitiveCompare: @"SHA1"] == NSOrderedSame  ) {
        hmacAlgorithm = kCCHmacAlgSHA1;
        hmacLength = CC_SHA1_DIGEST_LENGTH;
    } else if (  [algorithm caseInsensitiveCompare: @"SHA256"] == NSOrderedSame  ) {
        hmacAlgorithm = kCCHmacAlgSHA256;
        hmacLength = CC_SHA256_DIGEST_LENGTH;
    } else {
        return nil;
    }

    if (  digits == 0  ) {
        digits = 6;
    }
    if (  period == 0  ) {
        period = 30;
    }
    if (  digits > 8 || !isfinite(timestamp) || timestamp < 0 || timestamp >= (double)UINT64_MAX  ) {
        return nil;
    }

    uint64_t counter = (uint64_t) (timestamp / (NSTimeInterval) period);
    uint8_t counterBytes[8];
    for (  int i = 7; i >= 0; i--  ) {
        counterBytes[i] = (uint8_t) (counter & 0xFF);
        counter >>= 8;
    }

    unsigned char hmac[CC_SHA256_DIGEST_LENGTH];
    CCHmac(hmacAlgorithm, [keyData bytes], [keyData length], counterBytes, 8, hmac);

    unsigned int offset = hmac[hmacLength - 1] & 0x0F;
    unsigned int binaryCode = ((hmac[offset] & 0x7F) << 24)
                            | ((hmac[offset + 1] & 0xFF) << 16)
                            | ((hmac[offset + 2] & 0xFF) << 8)
                            | (hmac[offset + 3] & 0xFF);

    unsigned int modulo = 1;
    for (  NSUInteger i = 0; i < digits; i++  ) {
        modulo *= 10;
    }

    unsigned int otp = binaryCode % modulo;
    return [NSString stringWithFormat: @"%0*lu", (int)digits, (unsigned long)otp];
}

@end
