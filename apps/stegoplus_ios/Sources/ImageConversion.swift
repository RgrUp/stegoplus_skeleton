import Foundation
import ImageIO
import UniformTypeIdentifiers

enum ImageConversionError: Error, LocalizedError {
    case unreadable
    case encodeFailed

    var errorDescription: String? {
        switch self {
        case .unreadable:   return "This file could not be read as an image."
        case .encodeFailed: return "The image could not be converted to PNG."
        }
    }
}

/// Converts imported photos (HEIC, JPEG, PNG, TIFF, ...) to a PNG cover image
/// using ImageIO, which ships with iOS. No UIKit re-rendering is involved.
enum ImageConversion {

    struct Cover {
        let png: Data
        let width: Int
        let height: Int

        /// Maximum plaintext bytes the engine can embed in this cover.
        /// Mirrors the Rust layout: 2 LSBs per pixel (R and B), and a
        /// stream of header(14) + nonce(12) + salt(16) + ciphertext +
        /// GCM tag(16). The in-memory API does not compress. This number is
        /// informational only; the engine performs the real check.
        var capacityBytes: Int { max(0, (width * height) / 4 - 58) }
    }

    /// Decode any ImageIO-supported image and re-encode it as PNG.
    ///
    /// The EXIF orientation is applied to the pixels, so a portrait HEIC
    /// stays upright once it becomes a PNG (PNG has no reliable orientation
    /// tag). Metadata (GPS, camera info) is not copied to the output.
    ///
    /// `maxPixelSize` (longest side) downscales large photos; `nil` keeps
    /// the full size (the Hide workflow).
    ///
    /// Only call this on *cover* images. Never pass an encrypted stego PNG
    /// through here: re-encoding would destroy the hidden data.
    static func makePNGCover(from data: Data, maxPixelSize: Int? = nil) throws -> Cover {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              CGImageSourceGetCount(source) > 0,
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let w = props[kCGImagePropertyPixelWidth] as? Int,
              let h = props[kCGImagePropertyPixelHeight] as? Int
        else { throw ImageConversionError.unreadable }

        // A thumbnail at full size with the transform applied is the
        // standard ImageIO way to bake orientation into the pixels.
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: min(max(w, h), maxPixelSize ?? max(w, h)),
            kCGImageSourceShouldCacheImmediately: true,
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
        else { throw ImageConversionError.unreadable }

        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out as CFMutableData, UTType.png.identifier as CFString, 1, nil)
        else { throw ImageConversionError.encodeFailed }
        CGImageDestinationAddImage(dest, image, nil)
        guard CGImageDestinationFinalize(dest) else { throw ImageConversionError.encodeFailed }

        return Cover(png: out as Data, width: image.width, height: image.height)
    }
}
