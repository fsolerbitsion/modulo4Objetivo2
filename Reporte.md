# Resolución – Endpoint de checkout

> Numeración de líneas tomada del fragmento de código de la consigna (línea 1 = `public record CartItem(...)`).

```
 1  public record CartItem(int ProductId, int Quantity, decimal UnitPrice);
 ...
18      public async Task<IActionResult> Checkout(List<CartItem> items)
 ...
22          decimal total = 0;
23          foreach (var item in items)
24              total += item.Quantity * item.UnitPrice;
 ...
26          _db.Orders.Add(new Order { UserId = userId, Total = total });
27          await _db.SaveChangesAsync();
28          await _payments.ChargeAsync(userId, total);
```

---

## 1. Datos que la API toma del cliente y no debería confiar

| # | Dato | Líneas | Problema |
|---|------|--------|----------|
| A | `UnitPrice` | 1, 24 | El **precio lo decide el cliente**. La API lo multiplica sin compararlo con el precio real del producto. |
| B | `Quantity` | 1, 24 | No hay validación de rango: acepta **0, negativos** o valores enormes. |
| C | `ProductId` | 1, 18–24 | Nunca se verifica que el producto **exista** (ni que esté activo). Además ni siquiera se usa: la orden no registra qué se compró. |
| D | `items` (la lista) | 18, 23 | No se valida que venga **con elementos** ni con un tamaño máximo. Una lista vacía genera una orden con total 0. |
| E | `total` (derivado) | 22–28 | Como se calcula solo con datos del cliente, se guarda (26) y se cobra (28) sin chequear que sea `> 0`. |

Lo único que la API toma de una fuente confiable es el `userId` (línea 20), que sale del token y no del body.

---

## 2. Bodies de ataque

### A. Precio manipulado (`UnitPrice`)
```json
[
  { "productId": 7, "quantity": 2, "unitPrice": 0.01 }
]
```
**Resultado:** se cobra `$0,02` por dos unidades de un producto que vale `$100.000` cada una. Con `"unitPrice": 0` el producto sale gratis.

### B. Cantidad negativa (`Quantity`)
```json
[
  { "productId": 7, "quantity": -5, "unitPrice": 100000 }
]
```
**Resultado:** `total = -500000`. Se guarda una orden con total negativo y se llama a `ChargeAsync` con monto negativo: según la pasarela, termina en un **reembolso/crédito a favor del atacante** o en datos contables corruptos.

Variante para "anular" el precio de un producto caro sin que el total se vea raro:
```json
[
  { "productId": 7,  "quantity": 1,  "unitPrice": 100000 },
  { "productId": 99, "quantity": -1, "unitPrice": 99999 }
]
```
**Resultado:** total = `$1`. El atacante se lleva el producto 7 pagando un peso, y el total positivo pasa desapercibido si alguien solo vigila montos negativos.

Variante con cantidad gigante:
```json
[
  { "productId": 7, "quantity": 2147483647, "unitPrice": 79228162514264337593543950335 }
]
```
**Resultado:** `OverflowException` en el `decimal` → error 500. Sirve para provocar fallas y, si hay mucho volumen, como DoS.

### C. Producto inexistente (`ProductId`)
```json
[
  { "productId": 999999, "quantity": 1, "unitPrice": 1 }
]
```
**Resultado:** se crea y cobra una orden por algo que no existe. Combinado con B, un producto "fantasma" con cantidad negativa sirve para restar del total sin dejar rastro, porque las líneas de la orden ni se guardan.

### D. Lista vacía
```json
[]
```
**Resultado:** se crea una orden con `Total = 0` y se llama a la pasarela con $0. Basura en la base, llamadas innecesarias a la pasarela y, si el fulfillment se dispara por "orden creada", posible entrega sin pago.

---

## 3. ¿Por qué `min={1}` en React no protege a la API?

Porque es una validación que corre en el navegador del usuario: el atacante puede saltearla con DevTools, o directamente llamar al endpoint con Postman/curl sin pasar por el frontend. La validación del cliente sirve para la UX; la de seguridad tiene que estar siempre en el servidor.

---

## 4. Endpoint corregido

```csharp
using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

// El cliente SOLO envía qué producto y cuántos. Nada de precios.
public record CheckoutItemRequest(
    [Range(1, int.MaxValue)] int ProductId,
    [Range(1, 99)] int Quantity);

[Authorize]
[ApiController]
[Route("api/checkout")]
public class CheckoutController : ControllerBase
{
    private const int MinQuantity = 1;
    private const int MaxQuantity = 99;
    private const int MaxDistinctItems = 50;

    private readonly AppDbContext _db;
    private readonly IPaymentGateway _payments;

    public CheckoutController(AppDbContext db, IPaymentGateway payments)
    {
        _db = db;
        _payments = payments;
    }

    [HttpPost]
    public async Task<IActionResult> Checkout(
        [FromBody] List<CheckoutItemRequest>? items,
        CancellationToken ct)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrEmpty(userId))
            return Unauthorized();

        // --- 1. Validar la estructura del carrito ---
        if (items is null || items.Count == 0)
            return BadRequest(new { error = "El carrito está vacío." });

        if (items.Count > MaxDistinctItems)
            return BadRequest(new { error = $"Máximo {MaxDistinctItems} ítems por compra." });

        // Se valida explícitamente aunque [ApiController] ya aplique los [Range]:
        // la regla de negocio no debe depender solo de la configuración del pipeline.
        if (items.Any(i => i.Quantity < MinQuantity || i.Quantity > MaxQuantity))
            return BadRequest(new { error = $"La cantidad debe estar entre {MinQuantity} y {MaxQuantity}." });

        // Un mismo producto repetido en varias líneas no puede usarse para superar el máximo.
        var requested = items
            .GroupBy(i => i.ProductId)
            .Select(g => new { ProductId = g.Key, Quantity = g.Sum(i => i.Quantity) })
            .ToList();

        if (requested.Any(r => r.Quantity > MaxQuantity))
            return BadRequest(new { error = $"La cantidad por producto no puede superar {MaxQuantity}." });

        // --- 2. Buscar precios reales en la base ---
        var productIds = requested.Select(r => r.ProductId).ToList();

        var products = await _db.Products
            .AsNoTracking()
            .Where(p => productIds.Contains(p.Id) && p.IsActive)
            .Select(p => new { p.Id, p.Price })
            .ToDictionaryAsync(p => p.Id, p => p.Price, ct);

        var missing = productIds.Where(id => !products.ContainsKey(id)).ToList();
        if (missing.Count > 0)
            return BadRequest(new { error = "Uno o más productos no existen.", productIds = missing });

        // --- 3. Calcular el total en el servidor ---
        var lines = requested
            .Select(r => new OrderItem
            {
                ProductId = r.ProductId,
                Quantity  = r.Quantity,
                UnitPrice = products[r.ProductId]   // precio de la BD, guardado como snapshot
            })
            .ToList();

        decimal total = lines.Sum(l => l.Quantity * l.UnitPrice);

        if (total <= 0)
            return BadRequest(new { error = "El total de la compra no es válido." });

        // --- 4. Registrar la orden y cobrar ---
        var order = new Order
        {
            UserId = userId,
            Total  = total,
            Status = OrderStatus.PendingPayment,
            Items  = lines
        };

        _db.Orders.Add(order);
        await _db.SaveChangesAsync(ct);

        try
        {
            await _payments.ChargeAsync(userId, total);
            order.Status = OrderStatus.Paid;
        }
        catch
        {
            order.Status = OrderStatus.PaymentFailed;
            await _db.SaveChangesAsync(CancellationToken.None);
            return StatusCode(StatusCodes.Status402PaymentRequired,
                new { error = "No se pudo procesar el pago." });
        }

        await _db.SaveChangesAsync(CancellationToken.None);

        return Ok(new { orderId = order.Id, total });
    }
}
```

### Qué cambia y por qué

| Requisito | Cómo se cumple |
|-----------|----------------|
| El cliente envía solo `ProductId` y `Quantity` | El DTO `CheckoutItemRequest` ya no tiene `UnitPrice`; si el atacante lo manda igual, el model binding lo ignora. |
| El precio sale de la base | `products[r.ProductId]` viene de `_db.Products`; el precio se guarda en `OrderItem.UnitPrice` como snapshot del momento de la compra. |
| Cantidad entre 1 y 99 | `[Range(1, 99)]` + chequeo explícito + chequeo después de agrupar duplicados (evita mandar `99` + `99` del mismo producto). |
| El producto tiene que existir | Se consulta con `p.IsActive`; cualquier id que falte devuelve 400 con la lista de ids inválidos. |
| Total ≤ 0 se rechaza | `if (total <= 0) return BadRequest(...)`, antes de crear la orden y de llamar a la pasarela. |

**Mejoras extra:**
- Lista vacía o con más de 50 ítems → 400 (evita órdenes basura y payloads enormes).
- Con cantidad ≤ 99, a lo sumo 50 ítems y precios de la BD, el `decimal` no puede desbordarse.
- La orden registra sus líneas (`Items`), así queda trazabilidad de qué se compró y a qué precio.
- La orden se crea como `PendingPayment` y solo pasa a `Paid` si el cobro sale bien; si falla queda `PaymentFailed` en lugar de una orden "cobrada" que nunca se pagó.
- `userId` se sigue tomando del token, nunca del body.

> Se asume que existen las entidades `Product { Id, Price, IsActive }`, `OrderItem { ProductId, Quantity, UnitPrice }`, `Order.Items`, `Order.Status` y el enum `OrderStatus`. Si `Product` no tiene `IsActive`, alcanza con quitar esa condición del `Where`.
