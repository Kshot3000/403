# 403.kshot.tech

`index.html` in the repository root is the page. GitHub Pages serves `main`, so a merge publishes it.

| File | What it is |
| --- | --- |
| `style.css`, `page.js` | Layout, and the link between scrolling and the 3D world |
| `src/world.js` | The 3D world, made with three.js |
| `world.js` | The built copy that the page loads. Don't edit it. |
| `fonts/` | Archivo, under the SIL Open Font License |

After a change to `src/world.js`, run `npm ci && npm run build` in this folder and commit `world.js`.
After any change here, raise the `?v=` numbers in `index.html` and `page.js`, so that browsers load the new files.

The page works without JavaScript or 3D. With "reduce motion" on, each section shows one still scene.
