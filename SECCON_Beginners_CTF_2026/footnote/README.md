# SECCON Beginners CTF - footnote Writeup

## Challenge Information

Category: Web

Difficulty: Medium

Description: 
> It seems that the article contains a small footnote known only to the author.

The challenge provided a website and a ZIP file containing the source code.

When I opened the website, I found a simple blog-like application containing several posts written by two different users. A search bar in the center allowed filtering articles by title or author name.

![Website](images/01-website.png)

---

## Initial Investigation

The challenge description suggested that there might be hidden information not visible from the frontend.

I first inspected the page using the browser developer tools, but there was no obvious flag embedded in the HTML.

Looking at the network activity, I noticed that article data was being retrieved from the following endpoint:

`/api/articles/search`

I accessed the API directly and discovered additional information, such as user bio that were not displayed on the webpage itself. Although these bios were not useful for obtaining the flag, they suggested that other hidden fields might also be exposed through the API.

![Articles API](images/02-articlesapi.png)

At this point, I decided to inspect the source code.

---

## Reading the Source Code
### Finding `secretMemo`

While examining `migration.sql` and `schema.prisma`, I discovered a `profile` table containing a suspicious field named `secretMemo`.

Next, I checked `seed.ts`.

I found that the user "佐藤みお" had a predefined secretMemo, while the admin account did not.

The same file contained the following function:

`getSecretMemo()`

which generated a value using:

`randomBytes(6).toString("hex")`

This told me that the admin's `secretMemo` would be a randomly generated 12-character lowercase hexadecimal string.

Since the flag endpoint appeared to require this value, obtaining it became my primary goal.

---

## Discovering the Flag Endpoint

In `server.ts`, I found the following route:

```ts
app.post("/api/claim", claimLimiter, async (req, res) => {
  ...
});
```

The endpoint compared the user-supplied value with the admin's `secretMemo`.

```ts
if (!admin?.profile || req.body.memo !== admin.profile.secretMemo) {
    res.status(403).json({ error: "forbidden" }); return; 
}
res.json({ flag });
```

If I could somehow obtain the admin's `secretMemo`, I would be able to retrieve the flag.

---

## Investigating the Search Filter

The next interesting file was `filter.ts`.

The validation logic looked like this:

```ts
const ALLOWED_FILTER_ROOTS = new Set(["title", "body", "author"]);
const FIELD_SEGMENT = /^[A-Za-z][A-Za-z0-9]*$/;

function validateFilterField(field: string) {
  const parts = field.split(".");
  const root = parts[0];

  if (!root || !ALLOWED_FILTER_ROOTS.has(root)) {
    throw new InvalidFilterError();
  }

  for (const part of parts) {
    if (!FIELD_SEGMENT.test(part)) {
      throw new InvalidFilterError();
    }
  }
}
```

At first glance, it looked secure.

However, the validation only checked that:

1. The first segment was one of:
- `title`
- `body`
- `author`
2. Every segment matched an alphanumeric pattern.

The code never verified whether the remaining path actually belonged to an approved set of fields.

As a result, any field beginning with `author` would pass validation:

`author.profile.bio`
`author.profile.displayName`
`author.profile.secretMemo`

and potentially many others.

---

## Nested Query Construction

The following function caught my attention:

```ts
function buildNestedWhere(...)
```

This function recursively converted a field path into a nested Prisma query.

For example:

`author.profile.secretMemo`

would eventually become a valid nested filter.

In other words, once a field path passed validation, the application automatically generated the corresponding Prisma query structure.

This meant that hidden fields such as `secretMemo` could be queried through the search API.

---

## Using startsWith for Enumeration

The final piece was the operator handling:

```ts
function buildStringCondition(op, value)
```

which allowed operators such as:

`startsWith`
`contains`
`equals`

Because arbitrary nested fields were accessible, it became possible to test prefixes of the hidden value.

For example:

`field=author.profile.secretMemo`
`op=startsWith`
`value=b`

If the response contained matching results, I knew the first character was `b`.

I could then continue with:

`ba`
`bb`
`bc`
...

until finding the next correct character.

By repeating this process, the entire 12-character hexadecimal string could be recovered.

This was essentially a blind enumeration attack against a hidden field.

A more secure implementation would explicitly whitelist every searchable field:

```ts
const ALLOWED_FIELDS = new Set([
  "title",
  "body",
  "author.profile.displayName",
  "author.profile.bio"
]);
```

instead of only validating the root field name.

---

## Automating the Attack

After identifying the first character manually, I wrote a simple Python script to automate the enumeration process.

The script repeatedly tested hexadecimal prefixes using the `startsWith` operator and extended the known prefix whenever a match was found.

Within a short time, the full `secretMemo` value was recovered.

![SecretMemo](images/03-secretmemo.png)

---

## Getting the Flag

Once I had the admin's `secretMemo`, obtaining the flag was straightforward.

I sent a POST request to:

`/api/claim`

with:

```http
{
  "memo": "<recovered secretMemo>"
}
```

The server accepted the value and returned the flag.

![Flag](images/04-flag.png)

----

## Thoughts

This was my first time participating in a CTF event.

Rather than aiming for a high ranking, I spent most of my time slowly working through challenges on my own and trying to understand how they worked.

Since SECCON Beginners is designed for newcomers, there were problems that even a beginner like me could solve. I found myself completely absorbed in the challenges before I realized how much time had passed.

Although I was not able to contribute much to my team, it was an incredibly valuable experience and I am glad I participated.

My understanding of security is still limited, so there may be mistakes in this writeup. Please treat it as the notes of a beginner sharing what they learned.

I hope to continue solving challenges and writing small writeups like this in the future.